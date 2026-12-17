//! `POST /v1/compliance/batch-check` — NDJSON streaming compliance checks.
//!
//! Each input line names a compliance contract (or an asset id whose contract
//! is looked up in the current snapshot) and an investor address. Checks go
//! through [`AllowedChecker`], which wraps the live Soroban RPC client with a
//! per-contract circuit breaker: after repeated RPC failures a contract is
//! short-circuited for [`COOLDOWN`] instead of hammering the node.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{body::Body, extract::State, Json};
use dashmap::DashMap;
use futures::StreamExt;
use serde::{Deserialize, Serialize};

use super::ApiError;
use crate::indexer::{address_scval, rpc_client::RpcClient, AppState};

/// Consecutive failures before a contract's circuit opens.
pub const FAILURE_THRESHOLD: u32 = 5;
/// How long an open circuit stays open before a probe is allowed again.
pub const COOLDOWN: Duration = Duration::from_secs(30);
/// Maximum lines accepted in one request (bounds memory and RPC work).
pub const MAX_BATCH: usize = 1_000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum CheckResult {
    Allowed { address: String },
    Denied { address: String },
    CircuitOpen { contract: String },
    Error { detail: String },
}

/// A live-RPC compliance checker with a per-contract circuit breaker.
#[derive(Clone)]
pub struct AllowedChecker {
    rpc: RpcClient,
    failures: Arc<DashMap<String, (u32, Instant)>>,
}

impl AllowedChecker {
    pub fn new(rpc: RpcClient) -> Self {
        Self {
            rpc,
            failures: Arc::new(DashMap::new()),
        }
    }

    fn is_open(&self, contract: &str) -> bool {
        self.failures.get(contract).is_some_and(|entry| {
            let (count, since) = *entry;
            count >= FAILURE_THRESHOLD && since.elapsed() < COOLDOWN
        })
    }

    fn record_success(&self, contract: &str) {
        self.failures.remove(contract);
    }

    fn record_failure(&self, contract: &str) {
        let mut entry = self
            .failures
            .entry(contract.to_string())
            .or_insert((0, Instant::now()));
        let (count, since) = entry.value_mut();
        if *count == 0 || since.elapsed() >= COOLDOWN {
            *since = Instant::now();
            *count = 1;
        } else {
            *count = count.saturating_add(1);
        }
    }

    /// Check one address via `is_allowed` on the live contract.
    pub async fn check(&self, contract: &str, address: &str) -> CheckResult {
        if self.is_open(contract) {
            return CheckResult::CircuitOpen {
                contract: contract.to_string(),
            };
        }
        let address_scval = match address_scval(address) {
            Ok(value) => value,
            Err(error) => {
                return CheckResult::Error {
                    detail: format!("invalid address {address}: {error}"),
                }
            }
        };
        match self
            .rpc
            .read(contract, "is_allowed", vec![address_scval])
            .await
        {
            Ok(outcome) => {
                self.record_success(contract);
                if outcome.value == serde_json::Value::Bool(false) {
                    CheckResult::Denied {
                        address: address.to_string(),
                    }
                } else {
                    CheckResult::Allowed {
                        address: address.to_string(),
                    }
                }
            }
            Err(error) => {
                self.record_failure(contract);
                CheckResult::Error {
                    detail: format!("{contract}: {error}"),
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct BatchEntry {
    contract: Option<String>,
    asset_id: Option<u64>,
    address: String,
}

#[derive(Debug, Serialize)]
pub struct BatchCheckResponse {
    pub checked: usize,
    pub results: Vec<CheckResult>,
    pub circuits_open: Vec<String>,
}

/// Read NDJSON lines from the request body as they arrive, then check every
/// entry with the shared [`AllowedChecker`].
pub async fn batch_check(
    State(state): State<AppState>,
    body: Body,
) -> Result<Json<BatchCheckResponse>, ApiError> {
    let snapshot = state.snapshot();
    let mut lines = Vec::new();
    let mut pending = Vec::new();
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| ApiError::BadRequest(format!("failed to read body: {e}")))?;
        pending.extend_from_slice(&chunk);
        while let Some(index) = pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = pending.drain(..=index).collect();
            if !line.iter().all(|byte| byte.is_ascii_whitespace()) {
                lines.push(line);
            }
        }
        if lines.len() > MAX_BATCH {
            return Err(ApiError::BadRequest(format!(
                "batch exceeds {MAX_BATCH} entries"
            )));
        }
    }
    if !pending.iter().all(|byte| byte.is_ascii_whitespace()) {
        lines.push(pending);
    }
    if lines.is_empty() {
        return Err(ApiError::BadRequest("expected NDJSON lines".to_string()));
    }
    if lines.len() > MAX_BATCH {
        return Err(ApiError::BadRequest(format!(
            "batch exceeds {MAX_BATCH} entries"
        )));
    }

    let mut results = Vec::with_capacity(lines.len());
    let mut circuits_open = HashSet::new();
    for line in lines {
        let entry: BatchEntry = serde_json::from_slice(&line)
            .map_err(|e| ApiError::BadRequest(format!("invalid batch line: {e}")))?;
        let contract = match entry.contract {
            Some(contract) => contract,
            None => {
                let id = entry.asset_id.ok_or_else(|| {
                    ApiError::BadRequest("each line needs 'contract' or 'asset_id'".to_string())
                })?;
                snapshot
                    .asset(id)
                    .ok_or_else(|| ApiError::NotFound(format!("no asset with id {id}")))?
                    .compliance_contract
                    .clone()
            }
        };
        let result = state.allowed_checker.check(&contract, &entry.address).await;
        if matches!(result, CheckResult::CircuitOpen { .. }) {
            circuits_open.insert(contract);
        }
        results.push(result);
    }

    Ok(Json(BatchCheckResponse {
        checked: results.len(),
        results,
        circuits_open: circuits_open.into_iter().collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checker() -> AllowedChecker {
        AllowedChecker::new(RpcClient::new(
            vec!["http://127.0.0.1:0".to_string()],
            "GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA".to_string(),
        ))
    }

    #[tokio::test]
    async fn circuit_opens_after_threshold_and_recovers() {
        let checker = checker();
        let contract = "CBX5SMLTXX6JP4HA5GQIO2V6QM7WCUGL2GZ6D4U773HMRI6RXISKPUR3";
        for _ in 0..FAILURE_THRESHOLD {
            checker.record_failure(contract);
        }
        assert!(checker.is_open(contract));
        // A stale-open circuit is allowed to probe again after the cooldown.
        checker.failures.insert(
            contract.to_string(),
            (FAILURE_THRESHOLD, Instant::now() - COOLDOWN),
        );
        assert!(!checker.is_open(contract));
    }

    #[tokio::test]
    async fn invalid_address_is_reported_without_rpc() {
        let checker = checker();
        assert!(matches!(
            checker.check("CFAKE", "not-an-address").await,
            CheckResult::Error { .. }
        ));
    }
}
