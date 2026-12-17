//! `POST /v1/admin/forensics/replay` — admin-only historical state diffing.
//!
//! Reconstructs an asset's holder state between two ledgers with the live
//! [`StateReconstructor`] and returns the ordered key/value changes plus the
//! commitment hash at each end. Access requires either the static admin bearer
//! token or an HS256 JWT with an admin role, and is limited to once per hour
//! per client (Redis-backed when configured).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    extract::{Query, State},
    http::HeaderMap,
    Json,
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::ApiError;
use crate::indexer::state_reconstitution::{
    CanonicalSha256Hasher, StateChange, StateCommitmentHasher, StateEntries, StateReconstructor,
};
use crate::indexer::AppState;
use crate::middleware::rate_limit::{RateLimiter, RedisRateLimiter};

/// Upper bound on the reconstructed ledger window (keeps a replay bounded).
pub const MAX_REPLAY_WINDOW: u32 = 64;
const FORENSICS_RATE_LIMIT: u64 = 1;
const FORENSICS_WINDOW_SECS: u64 = 3_600;

#[derive(Debug, Deserialize)]
pub struct ReplayQuery {
    pub asset_id: u64,
    pub from_ledger: u32,
    pub to_ledger: u32,
}

#[derive(Debug, Serialize)]
pub struct StateChangeRecord {
    pub key: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

pub struct ReplayLimiter {
    redis: Option<RedisRateLimiter>,
    local: Arc<DashMap<String, Instant>>,
}

impl Default for ReplayLimiter {
    fn default() -> Self {
        Self {
            redis: std::env::var("RWA_RATE_LIMIT_REDIS_URL")
                .ok()
                .and_then(|url| RedisRateLimiter::new(&url).ok()),
            local: Arc::new(DashMap::new()),
        }
    }
}

impl ReplayLimiter {
    /// One request per hour per client. The Redis sliding window is shared by
    /// all replicas; the in-memory map is only used when Redis is not configured.
    pub async fn check(&self, client: &str) -> Result<(), ApiError> {
        let key = format!("forensics:{client}");
        if let Some(limiter) = &self.redis {
            let (allowed, retry_after) = limiter
                .check(&key, FORENSICS_RATE_LIMIT, FORENSICS_WINDOW_SECS)
                .await
                .map_err(|error| {
                    ApiError::Unavailable(format!("rate limiter unavailable: {error}"))
                })?;
            if !allowed {
                return Err(ApiError::TooManyRequests(format!(
                    "replay allowed once per hour; retry in {}s",
                    retry_after.unwrap_or(FORENSICS_WINDOW_SECS)
                )));
            }
            return Ok(());
        }
        let mut entry = self.local.entry(key).or_insert_with(|| {
            Instant::now() - std::time::Duration::from_secs(FORENSICS_WINDOW_SECS + 1)
        });
        if entry.elapsed() < std::time::Duration::from_secs(FORENSICS_WINDOW_SECS) {
            return Err(ApiError::TooManyRequests(
                "replay allowed once per hour".to_string(),
            ));
        }
        *entry = Instant::now();
        Ok(())
    }
}

/// Accept the configured static admin token or a signed HS256 admin JWT.
pub fn verify_admin(headers: &HeaderMap) -> Result<(), ApiError> {
    let supplied = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    let admin_token = std::env::var("RWA_ADMIN_TOKEN").unwrap_or_default();
    if !admin_token.is_empty() && super::dlq::token_matches(&admin_token, supplied) {
        return Ok(());
    }
    let secret = std::env::var("RWA_ADMIN_JWT_SECRET").unwrap_or_default();
    if !secret.is_empty()
        && supplied.is_some_and(|token| verify_hs256_jwt(token, secret.as_bytes()))
    {
        return Ok(());
    }
    Err(ApiError::Unauthorized(
        "admin token or admin JWT required".to_string(),
    ))
}

/// Minimal HS256 JWT verifier (header/payload/signature), avoiding a new
/// dependency for a single admin endpoint. `exp` and an admin claim are both
/// enforced.
fn verify_hs256_jwt(token: &str, secret: &[u8]) -> bool {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let Some(header_bytes) = base64url_decode(header) else {
        return false;
    };
    if !String::from_utf8_lossy(&header_bytes).contains("HS256") {
        return false;
    }

    // 4. Collect Contract Events from Event Store / Snapshot
    let snapshot = state.snapshot();
    // Live events from the snapshot, then archived events for the same range (issue #48).
    let mut events: Vec<crate::models::Event> = snapshot
        .events
        .iter()
        .filter(|e| e.contract == query.contract_id && e.ledger >= query.from_ledger && e.ledger <= query.to_ledger)
        .cloned()
        .collect();
    if let Some(store) = crate::indexer::archive_store::ArchiveStore::from_env() {
        let archived = store
            .load_events(Some(&query.contract_id), Some(query.to_ledger), None)
            .map_err(|e| ApiError::Unavailable(format!("archive read failed: {e:?}")))?;
        let seen: std::collections::HashSet<u64> = events.iter().map(|e| e.id).collect();
        events.extend(
            archived
                .into_iter()
                .filter(|e| e.ledger >= query.from_ledger && e.ledger <= query.to_ledger && !seen.contains(&e.id)),
        );
    }

    // 5. In-Memory State Machine Reconstruction
    let hasher = Arc::new(CanonicalSha256Hasher);
    let mut initial_entries = StateEntries::new();
    let initial_hash = hasher.hash_state(&initial_entries);

    let mut reconstructor = StateReconstructor::new(
        query.from_ledger,
        initial_entries.clone(),
        initial_hash,
        hasher.clone(),
    )
    .map_err(|e| ApiError::Internal(format!("failed to initialize reconstructor: {e}")))?;

    // Group events by ledger
    let mut events_by_ledger: BTreeMap<u32, Vec<crate::models::Event>> = BTreeMap::new();
    for ev in events.iter() {
        events_by_ledger.entry(ev.ledger).or_default().push(ev.clone());
    }
    let Some(payload_bytes) = base64url_decode(payload) else {
        return false;
    };
    let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&payload_bytes) else {
        return false;
    };
    let now = chrono::Utc::now().timestamp();
    let expired = claims
        .get("exp")
        .and_then(|exp| exp.as_i64())
        .is_none_or(|exp| exp <= now);
    if expired {
        return false;
    }
    claims
        .get("role")
        .and_then(|role| role.as_str())
        .is_some_and(|role| role == "admin")
        || claims
            .get("sub")
            .and_then(|sub| sub.as_str())
            .is_some_and(|sub| sub == "admin")
}

    let mut current_entries = initial_entries;
    let mut total_replayed = 0;

    for seq in query.from_ledger + 1..=query.to_ledger {
        let mut changes = Vec::new();
        if let Some(ledger_events) = events_by_ledger.get(&seq) {
            for ev in ledger_events {
                total_replayed += 1;
                let key = ev.event_type.as_bytes().to_vec();
                let old_val = current_entries.get(&key).cloned();
                let new_val = Some(ev.data.to_string().into_bytes());

fn constant_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let mut output = Vec::with_capacity(input.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        accumulator = (accumulator << 6) | value(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
            accumulator &= (1u32 << bits) - 1;
        }
    }
    Some(output)
}

fn entries_for(holders: &[crate::models::Holder]) -> StateEntries {
    holders
        .iter()
        .map(|holder| {
            (
                holder.address.as_bytes().to_vec(),
                holder.balance.as_bytes().to_vec(),
            )
        })
        .collect()
}

fn diff_entries(before: &StateEntries, after: &StateEntries) -> Vec<StateChange> {
    let mut changes = Vec::new();
    for (key, new_value) in after {
        let old_value = before.get(key).cloned();
        if old_value.as_ref() != Some(new_value) {
            changes.push(StateChange {
                key: key.clone(),
                old_value,
                new_value: Some(new_value.clone()),
            });
        }
    }
    for (key, old_value) in before {
        if !after.contains_key(key) {
            changes.push(StateChange {
                key: key.clone(),
                old_value: Some(old_value.clone()),
                new_value: None,
            });
        }
    }
    changes
}

/// `POST /v1/admin/forensics/replay?asset_id=&from_ledger=&to_ledger=`
pub async fn replay(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ReplayQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_admin(&headers)?;
    let client = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
        .unwrap_or("anonymous")
        .to_string();
    state.replay_limiter.check(&client).await?;

    if query.to_ledger < query.from_ledger
        || query.to_ledger - query.from_ledger > MAX_REPLAY_WINDOW
    {
        return Err(ApiError::BadRequest(format!(
            "ledger window must be ordered and at most {MAX_REPLAY_WINDOW} ledgers"
        )));
    }
    let snapshot = state.snapshot();
    let asset = snapshot
        .asset(query.asset_id)
        .ok_or_else(|| ApiError::NotFound(format!("no asset with id {}", query.asset_id)))?;

    let hasher = CanonicalSha256Hasher;
    let mut reconstructor = StateReconstructor::with_canonical_sha256(
        query.from_ledger,
        StateEntries::new(),
        hasher.hash_state(&StateEntries::new()),
    )
    .map_err(|error| ApiError::BadRequest(error.to_string()))?;

    let mut previous = StateEntries::new();
    for ledger in (query.from_ledger + 1)..=query.to_ledger {
        let (holders, _) = super::time_travel::holders_snapshot(
            &state,
            &asset.token_contract,
            &asset.total_supply,
            &snapshot.events,
            ledger,
        );
        let entries = entries_for(&holders);
        let commitment = hasher.hash_state(&entries);
        let changes = diff_entries(&previous, &entries);
        reconstructor
            .apply_ledger(ledger, changes, commitment)
            .map_err(|error| ApiError::BadRequest(error.to_string()))?;
        previous = entries;
    }

    let before = super::time_travel::holders_snapshot(
        &state,
        &asset.token_contract,
        &asset.total_supply,
        &snapshot.events,
        query.from_ledger,
    )
    .0;
    let before_entries = entries_for(&before);
    let reconstructed = reconstructor
        .reconstitute(query.to_ledger)
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
    let changes: Vec<StateChangeRecord> = diff_entries(&before_entries, &reconstructed.entries)
        .into_iter()
        .map(|change| StateChangeRecord {
            key: hex::encode(change.key),
            old_value: change
                .old_value
                .map(|value| String::from_utf8_lossy(&value).into_owned()),
            new_value: change
                .new_value
                .map(|value| String::from_utf8_lossy(&value).into_owned()),
        })
        .collect();

    Ok(Json(json!({
        "asset_id": query.asset_id,
        "from_ledger": query.from_ledger,
        "to_ledger": query.to_ledger,
        "base_state_hash": hex::encode(hasher.hash_state(&before_entries)),
        "reconstructed_state_hash": hex::encode(reconstructed.state_hash),
        "change_count": changes.len(),
        "changes": changes,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_requires_valid_signature_and_admin_claim() {
        let secret = b"unit-test-secret";
        let header = b64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = b64url_encode(br#"{"sub":"admin","exp":9999999999}"#);
        let signing_input = format!("{header}.{payload}");
        let signature = b64url_encode(&hmac_sha256(secret, signing_input.as_bytes()));
        let token = format!("{signing_input}.{signature}");
        assert!(verify_hs256_jwt(&token, secret));
        assert!(!verify_hs256_jwt(&token, b"wrong-secret"));

        // A correctly signed token whose role is not admin must be rejected.
        let viewer_payload = b64url_encode(br#"{"sub":"viewer","exp":9999999999}"#);
        let viewer_input = format!("{header}.{viewer_payload}");
        let viewer_signature = b64url_encode(&hmac_sha256(secret, viewer_input.as_bytes()));
        assert!(!verify_hs256_jwt(
            &format!("{viewer_input}.{viewer_signature}"),
            secret
        ));
    }

    #[test]
    fn base64url_round_trips() {
        let bytes = b"hello world";
        assert_eq!(
            base64url_decode(&b64url_encode(bytes)).as_deref(),
            Some(bytes.as_slice())
        );
    }

    fn b64url_encode(input: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut output = String::new();
        for chunk in input.chunks(3) {
            let mut block = [0u8; 3];
            block[..chunk.len()].copy_from_slice(chunk);
            output.push(ALPHABET[(block[0] >> 2) as usize] as char);
            output.push(ALPHABET[(((block[0] & 0x03) << 4) | (block[1] >> 4)) as usize] as char);
            if chunk.len() > 1 {
                output
                    .push(ALPHABET[(((block[1] & 0x0f) << 2) | (block[2] >> 6)) as usize] as char);
            }
            if chunk.len() > 2 {
                output.push(ALPHABET[(block[2] & 0x3f) as usize] as char);
            }
        }
        output
    }
}
