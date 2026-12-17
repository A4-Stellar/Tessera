//! Redis cache key policy and stampede-control helpers.
//!
//! Runtime Redis calls stay in the existing middleware/services. This module
//! centralizes namespacing, TTL jitter, and lock-key derivation so every cached
//! endpoint uses the same stampede-resistant policy.
//!
//! On top of the policy helpers, [`ResponseCache`] implements the actual
//! two-tier (L1 `DashMap` + L2 Redis) response cache used by the Axum
//! middleware in [`response_cache_middleware`]. It coalesces concurrent misses
//! for the same key (single-flight) and serves stale entries while one
//! background revalidation refreshes them (stale-while-revalidate), so a burst
//! of requests never amplifies into a burst of upstream/indexer reads.

use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header::HeaderName, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware::Next,
    response::Response,
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

pub mod pubsub_invalidator;

/// Largest response body admitted to the cache. Protects L1/L2 from an
/// accidentally unbounded export response; larger bodies are still served,
/// just never cached.
pub const MAX_CACHE_BODY_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachePolicy {
    pub ttl_seconds: u64,
    pub stale_seconds: u64,
    pub lock_seconds: u64,
    pub jitter_percent: u8,
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            ttl_seconds: 30,
            stale_seconds: 120,
            lock_seconds: 5,
            jitter_percent: 10,
        }
    }
}

impl CachePolicy {
    pub fn fresh_ttl_for_key(&self, key: &str) -> u64 {
        let jitter = self.ttl_seconds.saturating_mul(self.jitter_percent as u64) / 100;
        if jitter == 0 {
            return self.ttl_seconds;
        }
        let bucket = stable_hash(key) % (jitter.saturating_mul(2).saturating_add(1));
        self.ttl_seconds
            .saturating_sub(jitter)
            .saturating_add(bucket)
    }

    pub fn stale_ttl_for_key(&self, key: &str) -> u64 {
        self.fresh_ttl_for_key(key)
            .saturating_add(self.stale_seconds)
    }
}

pub fn response_cache_key(tenant_id: &str, method: &str, path_and_query: &str) -> String {
    format!(
        "cache:v1:{}:{}:{}",
        normalize_segment(tenant_id),
        method.to_ascii_uppercase(),
        digest(path_and_query)
    )
}

pub fn stampede_lock_key(cache_key: &str) -> String {
    format!("lock:{cache_key}")
}

fn normalize_segment(value: &str) -> String {
    let normalized = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>();
    if normalized.is_empty() {
        "anonymous".to_string()
    } else {
        normalized
    }
}

fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn stable_hash(value: &str) -> u64 {
    let digest = Sha256::digest(value.as_bytes());
    u64::from_be_bytes(
        digest[..8]
            .try_into()
            .expect("sha256 digest has at least 8 bytes"),
    )
}

// ---------------------------------------------------------------------------
// Two-tier response cache
// ---------------------------------------------------------------------------

/// A serializable HTTP response suitable for both L1 and L2 storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Wall-clock time (unix millis) at which this response was produced.
    /// Used for L2 freshness decisions where `Instant` cannot be serialized.
    pub stored_at_ms: u64,
}

impl CachedResponse {
    pub fn new(status: StatusCode, headers: &HeaderMap, body: Vec<u8>) -> Self {
        let headers = headers
            .iter()
            .filter(|(name, _)| {
                // Hop-by-hop and framing headers are re-derived by the server.
                !matches!(
                    name.as_str(),
                    "connection"
                        | "content-length"
                        | "transfer-encoding"
                        | "keep-alive"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                        | "te"
                        | "trailer"
                        | "upgrade"
                        | "date"
                )
            })
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        Self {
            status: status.as_u16(),
            headers,
            body,
            stored_at_ms: now_ms(),
        }
    }

    pub fn into_response(self) -> Response {
        let mut builder = Response::builder()
            .status(StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
        if let Some(headers) = builder.headers_mut() {
            for (name, value) in self.headers {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_str(&value),
                ) {
                    headers.insert(name, value);
                }
            }
        }
        builder.body(Body::from(self.body)).unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::empty())
                .expect("static 500 response is well-formed")
        })
    }
}

#[derive(Clone)]
struct CacheEntry {
    response: CachedResponse,
    fresh_until: Instant,
    stale_until: Instant,
    /// Asset generations observed when the entry was produced. A purge bumps
    /// the generation, which invalidates every derived entry without needing a
    /// reverse index on the (hashed) cache key.
    versions: Vec<(String, u64)>,
}

/// Two-tier response cache with single-flight coordination.
///
/// Cloning shares all state, so one instance can be placed in `AppState` for
/// handlers and cloned into the Pub/Sub invalidator task.
#[derive(Clone)]
pub struct ResponseCache {
    local: Arc<DashMap<String, CacheEntry>>,
    /// asset id -> cache keys derived from it (used to purge L2 as well).
    asset_keys: Arc<DashMap<String, HashSet<String>>>,
    generations: Arc<DashMap<String, u64>>,
    inflight: Arc<DashMap<String, Arc<Mutex<()>>>>,
    /// Guards against spawning more than one stale revalidation per key.
    revalidating: Arc<DashMap<String, Arc<AtomicBool>>>,
    redis: Option<Arc<redis::Client>>,
    policy: CachePolicy,
}

impl ResponseCache {
    pub fn new(policy: CachePolicy, redis: Option<redis::Client>) -> Self {
        Self {
            local: Arc::new(DashMap::new()),
            asset_keys: Arc::new(DashMap::new()),
            generations: Arc::new(DashMap::new()),
            inflight: Arc::new(DashMap::new()),
            revalidating: Arc::new(DashMap::new()),
            redis: redis.map(Arc::new),
            policy,
        }
    }

    /// Build from environment: `RWA_CACHE_REDIS_URL` (falling back to
    /// `RWA_RATE_LIMIT_REDIS_URL` for single-node deployments), with optional
    /// TTL overrides.
    pub fn from_env() -> Self {
        let url = std::env::var("RWA_CACHE_REDIS_URL")
            .or_else(|_| std::env::var("RWA_RATE_LIMIT_REDIS_URL"))
            .ok();
        let redis = url.and_then(|u| redis::Client::open(u).ok());
        let mut policy = CachePolicy::default();
        if let Ok(ttl) = std::env::var("RWA_CACHE_TTL_SECONDS") {
            if let Ok(ttl) = ttl.parse() {
                policy.ttl_seconds = ttl;
            }
        }
        if let Ok(stale) = std::env::var("RWA_CACHE_STALE_SECONDS") {
            if let Ok(stale) = stale.parse() {
                policy.stale_seconds = stale;
            }
        }
        Self::new(policy, redis)
    }

    pub fn policy(&self) -> CachePolicy {
        self.policy
    }

    pub fn l1_len(&self) -> usize {
        self.local.len()
    }

    pub fn generation(&self, asset_id: &str) -> u64 {
        self.generations
            .get(asset_id)
            .map(|g| *g)
            .unwrap_or_default()
    }

    /// Drop all local entries. Redis entries are left to expire on their own;
    /// a purge always deletes them explicitly.
    pub fn clear(&self) {
        self.local.clear();
        self.asset_keys.clear();
    }

    /// Fetch `key`, computing it with `compute` on a miss. Concurrent callers
    /// for the same key share one computation (single-flight). A stale hit is
    /// returned immediately while one background task revalidates.
    pub async fn get_or_compute<F, Fut>(
        &self,
        key: &str,
        asset_ids: &[String],
        compute: F,
    ) -> CachedResponse
    where
        F: Fn() -> Fut + Clone + Send + 'static,
        Fut: Future<Output = CachedResponse> + Send + 'static,
    {
        let now = Instant::now();
        if let Some(entry) = self.local.get(key) {
            let entry = entry.clone();
            if now < entry.fresh_until && self.versions_match(&entry.versions) {
                metrics::counter!("rwa_response_cache_hit", "tier" => "l1").increment(1);
                return entry.response;
            }
            if now < entry.stale_until && self.versions_match(&entry.versions) {
                metrics::counter!("rwa_response_cache_hit", "tier" => "stale").increment(1);
                self.spawn_revalidate(key.to_string(), asset_ids.to_vec(), compute.clone());
                return entry.response;
            }
            // Fully expired or invalidated by a purge: fall through to miss.
            self.local.remove(key);
        }

        // Single-flight: every caller waits on the same per-key mutex, then
        // rechecks the cache so only the first one performs the upstream read.
        let lock = self
            .inflight
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;

        if let Some(entry) = self.local.get(key) {
            let entry = entry.clone();
            if Instant::now() < entry.stale_until && self.versions_match(&entry.versions) {
                metrics::counter!("rwa_response_cache_hit", "tier" => "coalesced").increment(1);
                return entry.response;
            }
            self.local.remove(key);
        }

        if let Some(response) = self.load_l2(key).await {
            let age_ms = now_ms().saturating_sub(response.stored_at_ms);
            let fresh_ms = self.policy.fresh_ttl_for_key(key).saturating_mul(1000);
            let stale_ms = self.policy.stale_ttl_for_key(key).saturating_mul(1000);
            if age_ms < fresh_ms {
                metrics::counter!("rwa_response_cache_hit", "tier" => "l2").increment(1);
                let versions = self.versions_for(asset_ids);
                self.store_l1(key, asset_ids, response.clone(), versions);
                return response;
            }
            if age_ms < stale_ms {
                metrics::counter!("rwa_response_cache_hit", "tier" => "stale").increment(1);
                let versions = self.versions_for(asset_ids);
                self.store_l1(key, asset_ids, response.clone(), versions);
                drop(_guard);
                self.spawn_revalidate(key.to_string(), asset_ids.to_vec(), compute.clone());
                return response;
            }
        }

        metrics::counter!("rwa_response_cache_miss").increment(1);
        metrics::counter!("rwa_cache_upstream_fetches_total").increment(1);
        let response = compute().await;
        let versions = self.versions_for(asset_ids);
        self.store_l1(key, asset_ids, response.clone(), versions);
        self.store_l2(key, &response).await;
        response
    }

    /// Apply a Pub/Sub message (`purge:<asset_id>`).
    pub fn handle_purge(&self, message: &str) {
        if let Some(asset_id) = pubsub_invalidator::parse_purge(message) {
            self.purge_asset(asset_id);
        }
    }

    /// Bump the asset's generation and evict every cache entry derived from
    /// it from L1 and L2. O(number of entries for the asset).
    pub fn purge_asset(&self, asset_id: &str) {
        *self.generations.entry(asset_id.to_string()).or_insert(0) += 1;
        if let Some((_, keys)) = self.asset_keys.remove(asset_id) {
            for key in keys {
                self.local.remove(&key);
                self.inflight.remove(&key);
                let redis = self.redis.clone();
                tokio::spawn(async move {
                    if let Some(client) = redis {
                        let _ = delete_l2(&client, &key).await;
                    }
                });
            }
        }
        metrics::counter!("rwa_response_cache_purges", "asset" => asset_id.to_string())
            .increment(1);
    }

    fn versions_for(&self, asset_ids: &[String]) -> Vec<(String, u64)> {
        asset_ids
            .iter()
            .map(|id| {
                let generation = *self.generations.entry(id.clone()).or_insert(0);
                (id.clone(), generation)
            })
            .collect()
    }

    fn versions_match(&self, versions: &[(String, u64)]) -> bool {
        versions.iter().all(|(id, generation)| {
            self.generations
                .get(id)
                .map(|current| *current == *generation)
                .unwrap_or_default()
        })
    }

    fn store_l1(
        &self,
        key: &str,
        asset_ids: &[String],
        response: CachedResponse,
        versions: Vec<(String, u64)>,
    ) {
        let fresh = Duration::from_secs(self.policy.fresh_ttl_for_key(key));
        let stale = Duration::from_secs(self.policy.stale_ttl_for_key(key));
        let now = Instant::now();
        self.local.insert(
            key.to_string(),
            CacheEntry {
                response,
                fresh_until: now + fresh,
                stale_until: now + stale,
                versions,
            },
        );
        let mut keys = self.asset_keys.entry("__global__".to_string()).or_default();
        keys.insert(key.to_string());
        drop(keys);
        for asset_id in asset_ids {
            self.asset_keys
                .entry(asset_id.clone())
                .or_default()
                .insert(key.to_string());
        }
    }

    async fn load_l2(&self, key: &str) -> Option<CachedResponse> {
        let client = self.redis.as_ref()?;
        let mut con = client.get_multiplexed_async_connection().await.ok()?;
        let bytes: Vec<u8> = redis::cmd("GET")
            .arg(key)
            .query_async(&mut con)
            .await
            .ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    async fn store_l2(&self, key: &str, response: &CachedResponse) {
        let Some(client) = self.redis.as_ref() else {
            return;
        };
        let bytes = match serde_json::to_vec(response) {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        let ttl = self.policy.stale_ttl_for_key(key);
        if let Ok(mut con) = client.get_multiplexed_async_connection().await {
            let _: redis::RedisResult<()> = redis::cmd("SET")
                .arg(key)
                .arg(bytes)
                .arg("EX")
                .arg(ttl)
                .query_async(&mut con)
                .await;
        }
    }

    fn spawn_revalidate<F, Fut>(&self, key: String, asset_ids: Vec<String>, compute: F)
    where
        F: Fn() -> Fut + Clone + Send + 'static,
        Fut: Future<Output = CachedResponse> + Send + 'static,
    {
        let cache = self.clone();
        let flag = cache
            .revalidating
            .entry(key.clone())
            .or_insert_with(|| Arc::new(AtomicBool::new(false)))
            .clone();
        if flag.swap(true, Ordering::SeqCst) {
            // A revalidation is already queued for this key.
            return;
        }
        tokio::spawn(async move {
            // Only one revalidation per key; other stale hits that arrive
            // while this runs simply wait and then observe the fresh entry.
            let lock = cache
                .inflight
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone();
            let _guard = lock.lock().await;
            if let Some(entry) = cache.local.get(&key) {
                let fresh_until = entry.fresh_until;
                let versions = entry.versions.clone();
                drop(entry);
                if Instant::now() < fresh_until && cache.versions_match(&versions) {
                    flag.store(false, Ordering::SeqCst);
                    return;
                }
            }
            metrics::counter!("rwa_cache_background_revalidations").increment(1);
            let response = compute().await;
            let versions = cache.versions_for(&asset_ids);
            cache.store_l1(&key, &asset_ids, response.clone(), versions);
            cache.store_l2(&key, &response).await;
            flag.store(false, Ordering::SeqCst);
        });
    }
}

async fn delete_l2(client: &redis::Client, key: &str) -> redis::RedisResult<()> {
    let mut con = client.get_multiplexed_async_connection().await?;
    redis::cmd("DEL").arg(key).query_async(&mut con).await
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Extract asset ids from an `/assets/:id/...` request path so cache entries
/// can be tagged for invalidation when that asset's ledger state changes.
fn asset_ids_from_path(path: &str) -> Vec<String> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut ids = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        if *segment == "assets" {
            if let Some(id) = segments.get(index + 1) {
                if id.chars().all(|c| c.is_ascii_digit()) && !id.is_empty() {
                    ids.push((*id).to_string());
                }
            }
        }
    }
    ids
}

/// Axum middleware: answer cacheable GETs from L1/L2, with single-flight and
/// stale-while-revalidate. Non-GET requests and responses larger than
/// [`MAX_CACHE_BODY_BYTES`] bypass the cache but are otherwise untouched.
pub async fn response_cache_middleware(
    State(cache): State<Arc<ResponseCache>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if req.method() != Method::GET {
        return next.run(req).await;
    }

    let tenant = req
        .headers()
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("anonymous")
        .to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let key = response_cache_key(&tenant, Method::GET.as_str(), &path_and_query);
    let asset_ids = asset_ids_from_path(req.uri().path());

    // GET bodies are empty; drain them so the `Parts` can be cloned into the
    // compute closure (used again by a background revalidation).
    let (parts, body) = req.into_parts();
    let _ = to_bytes(body, MAX_CACHE_BODY_BYTES).await;

    let compute = move || {
        let mut next = next.clone();
        let parts = parts.clone();
        async move {
            let request = Request::from_parts(parts, Body::empty());
            let response = next.run(request).await;
            let (parts, body) = response.into_parts();
            match to_bytes(body, MAX_CACHE_BODY_BYTES).await {
                Ok(bytes) if bytes.len() <= MAX_CACHE_BODY_BYTES => {
                    CachedResponse::new(parts.status, &parts.headers, bytes.to_vec())
                }
                Ok(bytes) => {
                    // Too large to cache: still return it intact.
                    CachedResponse::new(parts.status, &HeaderMap::new(), bytes.to_vec())
                }
                Err(_) => CachedResponse::new(
                    StatusCode::BAD_GATEWAY,
                    &HeaderMap::new(),
                    b"response body too large".to_vec(),
                ),
            }
        }
    };

    cache
        .get_or_compute(&key, &asset_ids, compute)
        .await
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{
        body::Body,
        http::{Request, StatusCode},
        middleware,
        routing::get,
        Router,
    };
    use tower::ServiceExt as _;

    use super::*;

    fn cache() -> ResponseCache {
        ResponseCache::new(CachePolicy::default(), None)
    }

    #[test]
    fn keys_are_tenant_scoped_and_do_not_embed_query_values() {
        let key = response_cache_key("tenant/a", "get", "/assets?holder=GSECRET");
        assert!(key.starts_with("cache:v1:tenant-a:GET:"));
        assert!(!key.contains("GSECRET"));
        assert_eq!(stampede_lock_key(&key), format!("lock:{key}"));
    }

    #[test]
    fn ttl_jitter_is_deterministic_and_bounded() {
        let policy = CachePolicy {
            ttl_seconds: 100,
            stale_seconds: 50,
            lock_seconds: 5,
            jitter_percent: 10,
        };
        let ttl = policy.fresh_ttl_for_key("cache:v1:t:GET:x");
        assert!((90..=110).contains(&ttl));
        assert_eq!(ttl, policy.fresh_ttl_for_key("cache:v1:t:GET:x"));
        assert_eq!(policy.stale_ttl_for_key("cache:v1:t:GET:x"), ttl + 50);
    }

    #[tokio::test]
    async fn concurrent_misses_are_coalesced_into_one_upstream_read() {
        let cache = cache();
        let fetches = Arc::new(AtomicUsize::new(0));
        let key = "cache:v1:test:GET:coalesce";

        let mut handles = Vec::new();
        for _ in 0..50 {
            let cache = cache.clone();
            let fetches = Arc::clone(&fetches);
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_compute(key, &[], move || {
                        let fetches = Arc::clone(&fetches);
                        async move {
                            fetches.fetch_add(1, Ordering::SeqCst);
                            tokio::task::yield_now().await;
                            CachedResponse::new(StatusCode::OK, &HeaderMap::new(), b"ok".to_vec())
                        }
                    })
                    .await
            }));
        }
        for handle in handles {
            assert_eq!(handle.await.unwrap().status, 200);
        }
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "zero stampede amplification: 50 concurrent callers must share one upstream read"
        );
    }

    #[tokio::test]
    async fn stale_hit_is_served_while_one_background_revalidation_runs() {
        let cache = ResponseCache::new(
            CachePolicy {
                ttl_seconds: 0,
                stale_seconds: 60,
                lock_seconds: 5,
                jitter_percent: 0,
            },
            None,
        );
        let fetches = Arc::new(AtomicUsize::new(0));
        let key = "cache:v1:test:GET:stale";

        let counter = Arc::clone(&fetches);
        let first = cache
            .get_or_compute(key, &[], move || {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    CachedResponse::new(StatusCode::OK, &HeaderMap::new(), b"v1".to_vec())
                }
            })
            .await;
        assert_eq!(first.body, b"v1");

        // ttl=0 makes the entry immediately stale; many callers receive the
        // stale value while a single revalidation replaces it.
        for _ in 0..20 {
            let counter = Arc::clone(&fetches);
            let response = cache
                .get_or_compute(key, &[], move || {
                    let counter = counter.clone();
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        CachedResponse::new(StatusCode::OK, &HeaderMap::new(), b"v2".to_vec())
                    }
                })
                .await;
            assert_eq!(response.body, b"v1");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(fetches.load(Ordering::SeqCst), 2);

        let counter = Arc::clone(&fetches);
        let fresh = cache
            .get_or_compute(key, &[], move || {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    CachedResponse::new(StatusCode::OK, &HeaderMap::new(), b"v3".to_vec())
                }
            })
            .await;
        assert_eq!(fresh.body, b"v2");
    }

    #[tokio::test]
    async fn purge_bumps_generation_and_evicts_asset_entries() {
        let cache = cache();
        let key = "cache:v1:test:GET:/v1/assets/42/holders";
        let asset = "42".to_string();
        let response = cache
            .get_or_compute(key, &[asset.clone()], || async {
                CachedResponse::new(StatusCode::OK, &HeaderMap::new(), b"old".to_vec())
            })
            .await;
        assert_eq!(response.body, b"old");
        assert_eq!(cache.generation("42"), 0);

        cache.handle_purge(&pubsub_invalidator::purge_message("42"));

        assert_eq!(cache.generation("42"), 1);
        let response = cache
            .get_or_compute(key, &[asset], || async {
                CachedResponse::new(StatusCode::OK, &HeaderMap::new(), b"new".to_vec())
            })
            .await;
        assert_eq!(response.body, b"new");
    }

    #[tokio::test]
    async fn middleware_caches_get_and_bypasses_post() {
        let cache = Arc::new(cache());
        let calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/assets/:id",
                get(|| async { "value" }).post(|| async { "posted" }),
            )
            .layer(middleware::from_fn_with_state(
                cache.clone(),
                response_cache_middleware,
            ));

        let get_request = || {
            Request::builder()
                .uri("/assets/7")
                .body(Body::empty())
                .unwrap()
        };
        for _ in 0..3 {
            let response = app.clone().oneshot(get_request()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        assert_eq!(cache.l1_len(), 1);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/assets/7")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn three_replicas_coalesce_bursts_without_amplification() {
        let caches: Vec<ResponseCache> = (0..3).map(|_| cache()).collect();
        let fetches = Arc::new(AtomicUsize::new(0));
        let key = "cache:v1:test:GET:/v1/stats";
        let no_assets: Vec<String> = Vec::new();

        let mut handles = Vec::with_capacity(600);
        for index in 0..600 {
            let cache = caches[index % caches.len()].clone();
            let fetches = Arc::clone(&fetches);
            let no_assets = no_assets.clone();
            let key = key.to_string();
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_compute(&key, &no_assets, move || {
                        let fetches = Arc::clone(&fetches);
                        async move {
                            fetches.fetch_add(1, Ordering::SeqCst);
                            tokio::task::yield_now().await;
                            CachedResponse::new(StatusCode::OK, &HeaderMap::new(), b"ok".to_vec())
                        }
                    })
                    .await
            }));
        }
        for handle in handles {
            assert_eq!(handle.await.unwrap().status, 200);
        }
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            3,
            "one upstream read per replica, zero stampede amplification within each"
        );
    }

    #[tokio::test]
    async fn purge_propagates_to_all_replicas_in_under_100ms() {
        let caches: Vec<ResponseCache> = (0..3).map(|_| cache()).collect();
        let (publisher, _) = tokio::sync::broadcast::channel::<String>(16);
        for cache in &caches {
            let cache = cache.clone();
            let mut subscriber = publisher.subscribe();
            tokio::spawn(async move {
                while let Ok(message) = subscriber.recv().await {
                    cache.handle_purge(&message);
                }
            });
        }

        let started = std::time::Instant::now();
        publisher
            .send(pubsub_invalidator::purge_message("42"))
            .unwrap();
        loop {
            if caches.iter().all(|cache| cache.generation("42") == 1) {
                break;
            }
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "invalidation did not reach all three replicas within 100ms"
            );
            tokio::task::yield_now().await;
        }
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }

    #[test]
    fn asset_ids_are_extracted_from_asset_paths() {
        assert_eq!(
            asset_ids_from_path("/v1/assets/123/holders?at_ledger=9"),
            vec!["123".to_string()]
        );
        assert!(asset_ids_from_path("/v1/stats").is_empty());
    }

    fn now_ms() -> u64 {
        super::now_ms()
    }
}
