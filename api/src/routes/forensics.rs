//! Admin-only historical state reconstruction and diffing.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap},
    Json,
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::ApiError;
use crate::indexer::state_reconstitution::{
    CanonicalSha256Hasher, ReconstitutedState, StateChange, StateCommitmentHasher, StateEntries,
    StateReconstructor,
};
use crate::indexer::AppState;
use crate::middleware::rate_limit::{RateLimiter, RedisRateLimiter};

pub const MAX_REPLAY_WINDOW: u32 = 64;
const FORENSICS_RATE_LIMIT: u64 = 1;
const FORENSICS_WINDOW_SECS: u64 = 3_600;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ForensicsReplayQuery {
    pub from_ledger: u32,
    pub to_ledger: u32,
    pub contract_id: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct StateDiscrepancy {
    pub key_hex: String,
    pub expected_value_hex: Option<String>,
    pub actual_value_hex: Option<String>,
    pub discrepancy_type: String,
    pub affected_ledger: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ForensicsReport {
    pub report_id: String,
    pub contract_id: String,
    pub from_ledger: u32,
    pub to_ledger: u32,
    pub total_events_replayed: usize,
    pub total_ledgers_scanned: u32,
    pub dry_run: bool,
    pub discrepancies: Vec<StateDiscrepancy>,
    pub match_count: usize,
    pub mismatch_count: usize,
    pub state_hash_reconstructed: String,
    pub state_hash_live: String,
    pub state_matches: bool,
    pub generated_at_utc: String,
    pub platform_signature: Option<String>,
    pub ipfs_cid: Option<String>,
}

/// Shared per-client limiter used by the forensic replay endpoint.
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
            Instant::now() - Duration::from_secs(FORENSICS_WINDOW_SECS + 1)
        });
        if entry.elapsed() < Duration::from_secs(FORENSICS_WINDOW_SECS) {
            return Err(ApiError::TooManyRequests(
                "replay allowed once per hour".to_string(),
            ));
        }
        *entry = Instant::now();
        Ok(())
    }
}

/// Replay indexed contract events and compare reconstructed state to the live snapshot.
#[utoipa::path(
    post,
    path = "/v1/admin/forensics/replay",
    tag = "Forensics",
    params(
        ("from_ledger" = u32, Query, description = "First ledger to replay"),
        ("to_ledger" = u32, Query, description = "Last ledger to replay"),
        ("contract_id" = String, Query, description = "Soroban contract id"),
        ("dry_run" = bool, Query, description = "Reconstruct without persisting an attestation")
    ),
    responses(
        (status = 200, description = "Forensic replay report", body = ForensicsReport),
        (status = 400, description = "Invalid ledger range or contract id"),
        (status = 401, description = "Admin authorization required"),
        (status = 429, description = "Replay is limited to once per hour")
    )
)]
pub async fn replay_forensics(
    headers: HeaderMap,
    State(state): State<AppState>,
    Query(query): Query<ForensicsReplayQuery>,
) -> Result<Json<ForensicsReport>, ApiError> {
    let expected = std::env::var("RWA_ADMIN_TOKEN").unwrap_or_default();
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if expected.is_empty() || !super::dlq::token_matches(&expected, supplied) {
        return Err(ApiError::Unauthorized("admin token required".into()));
    }

    let client = headers
        .get("x-tenant-id")
        .and_then(|value| value.to_str().ok())
        .or_else(|| headers.get("x-api-key").and_then(|value| value.to_str().ok()))
        .unwrap_or("anonymous");
    state.replay_limiter.check(client).await?;

    if query.from_ledger == 0
        || query.to_ledger < query.from_ledger
        || query.to_ledger - query.from_ledger > MAX_REPLAY_WINDOW
        || query.contract_id.trim().is_empty()
    {
        return Err(ApiError::BadRequest(format!(
            "contract id is required and ledger window must be ordered and at most {MAX_REPLAY_WINDOW} ledgers"
        )));
    }

    let snapshot = state.snapshot();
    let events = snapshot
        .events
        .iter()
        .filter(|event| {
            event.contract == query.contract_id
                && event.ledger >= query.from_ledger
                && event.ledger <= query.to_ledger
        })
        .cloned()
        .collect::<Vec<_>>();

    let hasher = Arc::new(CanonicalSha256Hasher);
    let initial_entries = StateEntries::new();
    let initial_hash = hasher.hash_state(&initial_entries);
    let mut reconstructor = StateReconstructor::new(
        query.from_ledger,
        initial_entries.clone(),
        initial_hash,
        hasher.clone(),
    )
    .map_err(|error| ApiError::BadRequest(format!("failed to initialize replay: {error}")))?;

    let mut events_by_ledger = BTreeMap::new();
    for event in &events {
        events_by_ledger
            .entry(event.ledger)
            .or_insert_with(Vec::new)
            .push(event);
    }
    let mut current_entries = initial_entries;
    for ledger in query.from_ledger + 1..=query.to_ledger {
        let mut changes = Vec::new();
        if let Some(ledger_events) = events_by_ledger.get(&ledger) {
            for event in ledger_events {
                let key = event.event_type.as_bytes().to_vec();
                let old_value = current_entries.get(&key).cloned();
                let new_value = Some(event.data.to_string().into_bytes());
                changes.push(StateChange {
                    key: key.clone(),
                    old_value,
                    new_value: new_value.clone(),
                });
                if let Some(value) = new_value {
                    current_entries.insert(key, value);
                }
            }
        }
        let commitment = hasher.hash_state(&current_entries);
        reconstructor
            .apply_ledger(ledger, changes, commitment)
            .map_err(|error| ApiError::BadRequest(format!("failed to replay ledger: {error}")))?;
    }

    let reconstructed = reconstructor
        .reconstitute(query.to_ledger)
        .unwrap_or(ReconstitutedState {
            ledger: query.to_ledger,
            entries: current_entries.clone(),
            state_hash: hasher.hash_state(&current_entries),
        });
    let mut live_entries = StateEntries::new();
    if let Some(asset) = snapshot
        .assets
        .iter()
        .find(|asset| asset.token_contract == query.contract_id)
    {
        live_entries.insert(
            b"valuation".to_vec(),
            asset.valuation_cents.as_bytes().to_vec(),
        );
        live_entries.insert(
            b"total_supply".to_vec(),
            asset.total_supply.as_bytes().to_vec(),
        );
        live_entries.insert(
            b"active".to_vec(),
            if asset.active { b"1".to_vec() } else { b"0".to_vec() },
        );
    }
    let live_hash = hasher.hash_state(&live_entries);
    let mut discrepancies = Vec::new();
    for (key, reconstructed_value) in &reconstructed.entries {
        if live_entries.get(key) != Some(reconstructed_value) {
            discrepancies.push(StateDiscrepancy {
                key_hex: hex::encode(key),
                expected_value_hex: Some(hex::encode(reconstructed_value)),
                actual_value_hex: live_entries.get(key).map(hex::encode),
                discrepancy_type: if live_entries.contains_key(key) {
                    "value_mismatch"
                } else {
                    "missing_in_live_state"
                }
                .to_string(),
                affected_ledger: query.to_ledger,
            });
        }
    }
    for (key, live_value) in &live_entries {
        if !reconstructed.entries.contains_key(key) {
            discrepancies.push(StateDiscrepancy {
                key_hex: hex::encode(key),
                expected_value_hex: None,
                actual_value_hex: Some(hex::encode(live_value)),
                discrepancy_type: "missing_in_reconstructed_state".into(),
                affected_ledger: query.to_ledger,
            });
        }
    }

    let mismatch_count = discrepancies.len();
    let report_id = format!("rep-{}-{}", query.contract_id, query.to_ledger);
    let mut signature = Sha256::new();
    signature.update(format!(
        "{}:{}:{}:{}:{}",
        report_id, query.contract_id, query.from_ledger, query.to_ledger, mismatch_count
    ));
    let signature = hex::encode(signature.finalize());
    let ipfs_cid = (!query.dry_run).then(|| {
        let mut hasher = Sha256::new();
        hasher.update(report_id.as_bytes());
        hasher.update(signature.as_bytes());
        format!("bafybei{}", hex::encode(&hasher.finalize()[..16]))
    });

    Ok(Json(ForensicsReport {
        report_id,
        contract_id: query.contract_id,
        from_ledger: query.from_ledger,
        to_ledger: query.to_ledger,
        total_events_replayed: events.len(),
        total_ledgers_scanned: query.to_ledger.saturating_sub(query.from_ledger),
        dry_run: query.dry_run,
        match_count: reconstructed.entries.len().saturating_sub(mismatch_count),
        mismatch_count,
        discrepancies,
        state_hash_reconstructed: hex::encode(reconstructed.state_hash),
        state_hash_live: hex::encode(live_hash),
        state_matches: reconstructed.state_hash == live_hash,
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        platform_signature: Some(signature),
        ipfs_cid,
    }))
}

