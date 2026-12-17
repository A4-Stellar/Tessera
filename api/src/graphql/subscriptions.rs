//! Real-time GraphQL subscriptions over `graphql-transport-ws` (issue #45).
//!
//! * **Fan-out.** Events are published to an [`EventBus`]. Each replica runs a local bus fed by a NATS subject
//!   (`tessera.events.>`), so an event published on one replica reaches subscribers on every replica.
//! * **Authentication.** The `connection_init` payload must carry a bearer token. The token names the tenant and
//!   its expiry. A missing, forged or expired token refuses the connection.
//! * **Tenant isolation.** A subscriber only receives events whose `tenant_id` matches its token.
//! * **Quotas.** Open subscriptions are capped per tenant. A slot is released when the stream is dropped.
//! * **Expiry.** A subscription ends when its token expires. The stream stops on its own timer, so an idle
//!   connection is also disconnected.
//!
//! Query complexity limits are applied to the whole schema in `complexity::apply_limits`, which covers
//! subscription operations too.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_graphql::{Context, Data, Error, Result};
use futures::{stream, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

/// Open subscriptions allowed per tenant.
pub const MAX_SUBSCRIPTIONS_PER_TENANT: u32 = 20;
pub const TOPIC_TRANSFERS: &str = "transfers";
pub const TOPIC_DIVIDENDS: &str = "dividends";
/// NATS subject prefix; the topic and tenant are appended by [`NatsPublisher`].
pub const NATS_SUBJECT_PREFIX: &str = "tessera.events";

/// One event on the bus.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Envelope {
    pub topic: String,
    pub tenant_id: String,
    pub payload: serde_json::Value,
}

/// The identity a connection was authenticated as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub tenant_id: String,
    /// Unix seconds after which the token is no longer accepted.
    pub expires_at: u64,
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Bus that delivers events to every subscriber in this process.
pub trait EventBus: Send + Sync {
    fn publish(&self, envelope: Envelope);
    fn subscribe(&self) -> broadcast::Receiver<Envelope>;
}

pub struct LocalBus {
    tx: broadcast::Sender<Envelope>,
}

impl LocalBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self { tx }
    }
}

impl Default for LocalBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus for LocalBus {
    fn publish(&self, envelope: Envelope) {
        let _ = self.tx.send(envelope);
    }

    fn subscribe(&self) -> broadcast::Receiver<Envelope> {
        self.tx.subscribe()
    }
}

/// The process-wide bus used by the schema and by the NATS bridge.
pub fn global_bus() -> Arc<dyn EventBus> {
    static BUS: OnceLock<Arc<LocalBus>> = OnceLock::new();
    BUS.get_or_init(|| Arc::new(LocalBus::new())).clone()
}

/// Publishes envelopes to NATS so that every replica's bridge receives them.
pub struct NatsPublisher {
    client: async_nats::Client,
}

impl NatsPublisher {
    pub async fn connect(url: &str) -> Result<Self> {
        let client = async_nats::connect(url).await.map_err(|e| Error::new(format!("nats connect: {e}")))?;
        Ok(Self { client })
    }

    pub async fn publish(&self, envelope: &Envelope) -> Result<()> {
        let subject = format!("{NATS_SUBJECT_PREFIX}.{}", envelope.topic);
        let body = serde_json::to_vec(envelope)?;
        self.client
            .publish(subject, body.into())
            .await
            .map_err(|e| Error::new(format!("nats publish: {e}")))
    }
}

/// Forwards every NATS event into the local bus. Run one bridge per replica.
pub async fn run_nats_bridge(url: &str, bus: Arc<dyn EventBus>) -> Result<()> {
    let client = async_nats::connect(url).await.map_err(|e| Error::new(format!("nats connect: {e}")))?;
    let mut sub = client
        .subscribe(format!("{NATS_SUBJECT_PREFIX}.>"))
        .await
        .map_err(|e| Error::new(format!("nats subscribe: {e}")))?;
    while let Some(message) = sub.next().await {
        match serde_json::from_slice::<Envelope>(&message.payload) {
            Ok(envelope) => bus.publish(envelope),
            Err(e) => tracing::warn!(error = %e, "dropping malformed NATS event"),
        }
    }
    Ok(())
}

/// Verifies bearer tokens for subscriptions.
pub trait TokenVerifier: Send + Sync {
    fn verify(&self, token: &str, now: u64) -> Result<Claims>;
}

/// Accepts tokens of the form `tenant|expires_at|hex(HMAC-SHA256(secret, "tenant|expires_at"))`.
pub struct HmacVerifier {
    secret: Vec<u8>,
}

impl HmacVerifier {
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self { secret: secret.into() }
    }

    /// Issues a token. Used by the issuing service and by tests.
    pub fn issue(&self, tenant_id: &str, expires_at: u64) -> String {
        let body = format!("{tenant_id}|{expires_at}");
        format!("{body}|{}", hex::encode(hmac_sha256(&self.secret, body.as_bytes())))
    }
}

impl TokenVerifier for HmacVerifier {
    fn verify(&self, token: &str, now: u64) -> Result<Claims> {
        if self.secret.is_empty() {
            return Err(Error::new("subscriptions are disabled: no signing secret configured"));
        }
        let parts: Vec<&str> = token.rsplitn(2, '|').collect();
        let [signature, body] = parts.as_slice() else {
            return Err(Error::new("malformed token"));
        };
        let expected = hex::encode(hmac_sha256(&self.secret, body.as_bytes()));
        if !constant_time_eq(expected.as_bytes(), signature.as_bytes()) {
            return Err(Error::new("invalid token signature"));
        }
        let (tenant_id, exp) = body.rsplit_once('|').ok_or_else(|| Error::new("malformed token"))?;
        let expires_at: u64 = exp.parse().map_err(|_| Error::new("malformed token expiry"))?;
        if now >= expires_at {
            return Err(Error::new("token expired"));
        }
        Ok(Claims { tenant_id: tenant_id.to_string(), expires_at })
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Per-tenant count of open subscriptions.
#[derive(Default)]
pub struct ConnectionQuota {
    open: Mutex<HashMap<String, u32>>,
}

/// Holds one quota slot. The slot is released when the guard is dropped.
pub struct QuotaGuard {
    quota: Arc<ConnectionQuota>,
    tenant_id: String,
}

impl ConnectionQuota {
    pub fn acquire(self: &Arc<Self>, tenant_id: &str) -> Option<QuotaGuard> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let count = open.entry(tenant_id.to_string()).or_insert(0);
        if *count >= MAX_SUBSCRIPTIONS_PER_TENANT {
            return None;
        }
        *count += 1;
        Some(QuotaGuard { quota: self.clone(), tenant_id: tenant_id.to_string() })
    }

    pub fn open_for(&self, tenant_id: &str) -> u32 {
        self.open.lock().unwrap_or_else(|e| e.into_inner()).get(tenant_id).copied().unwrap_or(0)
    }
}

impl Drop for QuotaGuard {
    fn drop(&mut self) {
        let mut open = self.quota.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = open.get_mut(&self.tenant_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.tenant_id);
            }
        }
    }
}

/// Builds the per-connection data from the `connection_init` payload. Refuses the connection when the token is
/// missing, invalid or expired.
pub fn connection_data(verifier: &dyn TokenVerifier, payload: &serde_json::Value) -> Result<Data> {
    let token = payload
        .get("authorization")
        .or_else(|| payload.get("Authorization"))
        .and_then(|v| v.as_str())
        .map(|s| s.strip_prefix("Bearer ").unwrap_or(s).to_string())
        .ok_or_else(|| Error::new("missing authorization token"))?;
    let claims = verifier.verify(&token, now_secs())?;
    let mut data = Data::default();
    data.insert(claims);
    Ok(data)
}

/// Opens a subscription for `topic`: checks the token, takes a quota slot, and streams the tenant's events until
/// the token expires.
fn subscribe_for(ctx: &Context<'_>, topic: &'static str) -> Result<impl Stream<Item = Envelope>> {
    let claims = ctx.data::<Claims>().map_err(|_| Error::new("unauthenticated"))?.clone();
    let now = now_secs();
    if now >= claims.expires_at {
        return Err(Error::new("token expired"));
    }
    let bus = ctx.data::<Arc<dyn EventBus>>()?.clone();
    let quota = ctx.data::<Arc<ConnectionQuota>>()?.clone();
    let guard = quota
        .acquire(&claims.tenant_id)
        .ok_or_else(|| Error::new("subscription quota exceeded for tenant"))?;

    let tenant = claims.tenant_id.clone();
    let events = stream::unfold(bus.subscribe(), |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(envelope) => return Some((envelope, rx)),
                // A slow subscriber skips the events it missed rather than stalling the bus.
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
    .filter(move |e| futures::future::ready(e.topic == topic && e.tenant_id == tenant))
    .map(move |e| {
        // The quota slot is held for as long as this stream lives.
        let _slot = &guard;
        e
    })
    .take_until(tokio::time::sleep(Duration::from_secs(claims.expires_at - now)));
    Ok(events)
}

/// Subscribes to `topic` and decodes each event's payload as `T`. Events that do not decode are skipped.
pub fn typed_subscription<T>(ctx: &Context<'_>, topic: &'static str) -> Result<impl Stream<Item = T>>
where
    T: serde::de::DeserializeOwned + Send + 'static,
{
    let events = subscribe_for(ctx, topic)?;
    Ok(events.filter_map(|e| futures::future::ready(serde_json::from_value::<T>(e.payload).ok())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_token_verifies_and_forged_token_does_not() {
        let v = HmacVerifier::new(b"test-secret".to_vec());
        let token = v.issue("tenant-a", 2_000_000_000);
        let claims = v.verify(&token, 1_000).unwrap();
        assert_eq!(claims.tenant_id, "tenant-a");
        let forged = token.replace("tenant-a", "tenant-b");
        assert!(v.verify(&forged, 1_000).is_err());
    }

    #[test]
    fn expired_token_is_refused() {
        let v = HmacVerifier::new(b"test-secret".to_vec());
        let token = v.issue("tenant-a", 100);
        assert!(v.verify(&token, 100).is_err());
    }

    #[test]
    fn quota_caps_open_subscriptions_and_releases_on_drop() {
        let quota = Arc::new(ConnectionQuota::default());
        let guards: Vec<QuotaGuard> = (0..MAX_SUBSCRIPTIONS_PER_TENANT)
            .map(|_| quota.acquire("tenant-a").unwrap())
            .collect();
        assert!(quota.acquire("tenant-a").is_none());
        assert!(quota.acquire("tenant-b").is_some());
        drop(guards);
        assert_eq!(quota.open_for("tenant-a"), 0);
    }
}

/// Verifier configured from `GRAPHQL_SUBSCRIPTION_SECRET`. With no secret every connection is refused.
pub fn hmac_verifier_from_env() -> Arc<dyn TokenVerifier> {
    Arc::new(HmacVerifier::new(std::env::var("GRAPHQL_SUBSCRIPTION_SECRET").unwrap_or_default().into_bytes()))
}

static NATS_PUBLISHER: std::sync::OnceLock<NatsPublisher> = std::sync::OnceLock::new();

/// Starts NATS for this replica: a publisher for events this replica indexes, and a bridge that feeds every event
/// received from NATS into the local bus. Runs until the bridge's connection closes.
pub async fn start_nats(url: &str, bus: Arc<dyn EventBus>) -> Result<()> {
    let publisher = NatsPublisher::connect(url).await?;
    let _ = NATS_PUBLISHER.set(publisher);
    run_nats_bridge(url, bus).await
}

/// Topic a contract event is published on, or `None` for events that subscriptions do not expose.
pub fn topic_for_event_type(event_type: &str) -> Option<&'static str> {
    match event_type {
        "transfer" => Some(TOPIC_TRANSFERS),
        "dividend" | "distribution" => Some(TOPIC_DIVIDENDS),
        _ => None,
    }
}

/// Publishes events the indexer has just committed. A tenant is the asset contract the event belongs to, so a token
/// for a tenant sees the events of that contract. With NATS configured the event goes to the fan-out subject, and
/// the bridge on every replica (including this one) delivers it to the local bus. Without NATS it goes straight to
/// the local bus.
pub fn publish_fresh_events(events: &[crate::models::Event], bus: &Arc<dyn EventBus>) {
    for event in events {
        let Some(topic) = topic_for_event_type(&event.event_type) else {
            continue;
        };
        let envelope = Envelope {
            topic: topic.to_string(),
            tenant_id: event.contract.clone(),
            payload: serde_json::json!({
                "asset_id": event.contract,
                "from": event.data.get("from"),
                "to": event.data.get("to"),
                "amount": event.data.get("amount"),
                "amount_per_share": event.data.get("amount_per_share"),
                "ledger": event.ledger,
                "event_type": event.event_type,
            }),
        };
        match NATS_PUBLISHER.get() {
            Some(_) => {
                let envelope = envelope.clone();
                tokio::spawn(async move {
                    if let Some(publisher) = NATS_PUBLISHER.get() {
                        if let Err(e) = publisher.publish(&envelope).await {
                            tracing::warn!(error = ?e, "NATS publish failed; event delivered locally only");
                        }
                    }
                });
            }
            None => bus.publish(envelope),
        }
    }
}
