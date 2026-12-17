//! `POST /v1/simulate` — pre-flight transaction simulation.
//!
//! Accepts either an unsigned base64 XDR transaction envelope
//! (`{"tx": "…"}`) or a high-level transfer intent
//! (`{"action":"transfer","asset_id":…,"from":…,"to":…,"amount":…}`).
//! The envelope is sent to Soroban's `simulateTransaction` endpoint (never
//! submitted on-chain) and the reported resource cost is returned verbatim.
//! For intents we additionally run the same compliance/velocity checks the
//! token contract would run, so callers get a reason rather than a generic
//! "simulation failed".

use axum::{extract::State, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use stellar_xdr::curr::{Limits, ReadXdr};
use utoipa::ToSchema;

use super::ApiError;
use crate::indexer::{
    address_scval, build_invoke_envelope, parse_i128, rpc_client::RpcClient, AppState,
};

/// Either a raw unsigned envelope or a high-level intent.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum SimulateRequest {
    /// An unsigned `TransactionEnvelope` encoded as base64 XDR.
    Transaction {
        #[schema(example = "AAAAAgAAAAB…")]
        tx: String,
    },
    /// A declarative transfer; the API builds the invoke envelope.
    Intent {
        #[schema(example = "transfer")]
        action: String,
        asset_id: u64,
        #[schema(example = "GABC…")]
        from: String,
        #[schema(example = "GDEF…")]
        to: String,
        /// Integer amount in the token's base units, decimal string to avoid
        /// JavaScript precision loss.
        #[schema(example = "10000000")]
        amount: String,
    },
}

/// Why a transfer would fail, even if the simulation itself succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Diagnostic {
    KycExpired { address: String },
    VelocityCapExceeded { observed: String, cap: String },
    FrozenBalance { address: String },
    SenderNotCompliant { address: String },
    RecipientNotCompliant { address: String },
    AssetPaused { asset_id: u64 },
    RpcUnavailable { detail: String },
}

/// Resource usage and pre-flight diagnostics for one simulated transaction.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SimulateResponse {
    pub simulated: bool,
    /// Asset id when the request was a high-level intent.
    pub asset_id: Option<u64>,
    pub latest_ledger: u32,
    /// Decoded return value of the invoked function.
    #[schema(value_type = Object)]
    pub return_value: serde_json::Value,
    /// Decoded diagnostic events emitted during simulation.
    #[schema(value_type = Object)]
    pub events: Vec<serde_json::Value>,
    /// Exact CPU instruction budget consumed (`cost.cpuInsns`).
    pub cpu_instructions: u64,
    /// Exact memory bytes consumed (`cost.memBytes`).
    pub memory_bytes: u64,
    /// Ledger bytes read by the footprint.
    pub storage_read_bytes: u64,
    /// Ledger bytes written by the footprint.
    pub storage_write_bytes: u64,
    /// Total storage footprint (`readBytes + writeBytes`).
    pub storage_footprint_bytes: u64,
    /// Soroban's `minResourceFee` for this simulation, in stroops.
    pub estimated_stroop_fee: u64,
    pub diagnostics: Vec<Diagnostic>,
    /// `false` when any pre-flight diagnostic indicates the transfer would be
    /// rejected on-chain.
    pub would_succeed: bool,
}

/// OpenAPI documentation for the simulation endpoint.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(simulate_handler),
    components(schemas(SimulateRequest, SimulateResponse, Diagnostic))
)]
pub struct SimulateApiDoc;

#[utoipa::path(
    post,
    path = "/v1/simulate",
    tag = "simulation",
    request_body = SimulateRequest,
    responses(
        (status = 200, description = "Simulation result with cost and diagnostics", body = SimulateResponse),
        (status = 400, description = "Malformed envelope or intent"),
        (status = 404, description = "Unknown asset id"),
        (status = 503, description = "Soroban RPC unavailable"),
    )
)]
pub async fn simulate_handler(
    State(state): State<AppState>,
    Json(req): Json<SimulateRequest>,
) -> Result<Json<SimulateResponse>, ApiError> {
    let rpc = RpcClient::new(
        state.config.rpc_urls.clone(),
        state.config.read_source.clone(),
    );
    let (envelope, asset_id) = match &req {
        SimulateRequest::Transaction { tx } => {
            // Reject malformed XDR before bothering the RPC node.
            stellar_xdr::curr::TransactionEnvelope::from_xdr_base64(tx, Limits::none())
                .map_err(|e| ApiError::BadRequest(format!("invalid transaction envelope: {e}")))?;
            (tx.clone(), None)
        }
        SimulateRequest::Intent {
            action,
            asset_id,
            from,
            to,
            amount,
        } => {
            if action != "transfer" {
                return Err(ApiError::BadRequest(format!(
                    "unsupported action '{action}'; only 'transfer' is supported"
                )));
            }
            let snapshot = state.snapshot();
            let asset = snapshot
                .asset(*asset_id)
                .ok_or_else(|| ApiError::NotFound(format!("no asset with id {asset_id}")))?;
            let amount = parse_i128(amount);
            if amount <= 0 {
                return Err(ApiError::BadRequest(
                    "amount must be a positive integer in base units".to_string(),
                ));
            }
            let args = vec![
                address_scval(from).map_err(|e| ApiError::BadRequest(e.to_string()))?,
                address_scval(to).map_err(|e| ApiError::BadRequest(e.to_string()))?,
                i128_scval(amount),
            ];
            (
                build_invoke_envelope(
                    &state.config.read_source,
                    &asset.token_contract,
                    "transfer",
                    args,
                )
                .map_err(|e| ApiError::BadRequest(e.to_string()))?,
                Some(*asset_id),
            )
        }
    };

    let outcome = rpc
        .simulate_envelope(&envelope)
        .await
        .map_err(|e| ApiError::Unavailable(format!("Soroban simulation failed: {e}")))?;

    let mut diagnostics = Vec::new();
    if let SimulateRequest::Intent {
        asset_id,
        from,
        to,
        amount,
        ..
    } = &req
    {
        let snapshot = state.snapshot();
        let asset = snapshot
            .asset(*asset_id)
            .expect("asset was validated above");
        diagnostics.extend(
            preflight(
                &rpc,
                &state,
                asset,
                from,
                to,
                parse_i128(amount),
                outcome.latest_ledger,
            )
            .await,
        );
    }

    let cost = outcome.cost;
    let read_bytes = cost.footprint().read_bytes();
    let write_bytes = cost.footprint().write_bytes();
    // Any diagnostic that names a concrete rejection reason means the transfer
    // would fail. `RpcUnavailable` is informational: the simulation itself
    // succeeded, we simply couldn't confirm the on-chain gates.
    let would_succeed = !diagnostics
        .iter()
        .any(|d| !matches!(d, Diagnostic::RpcUnavailable { .. }));

    Ok(Json(SimulateResponse {
        simulated: true,
        asset_id,
        latest_ledger: outcome.latest_ledger,
        return_value: outcome.value,
        events: outcome
            .diagnostics
            .iter()
            .filter_map(|event| serde_json::to_value(event).ok())
            .collect(),
        cpu_instructions: cost.cpu_instructions(),
        memory_bytes: cost.memory_bytes(),
        storage_read_bytes: read_bytes,
        storage_write_bytes: write_bytes,
        storage_footprint_bytes: read_bytes.saturating_add(write_bytes),
        estimated_stroop_fee: outcome.min_resource_fee,
        diagnostics,
        would_succeed,
    }))
}

/// Encode an `i128` as an `ScVal::I128` (hi/lo limbs, two's complement).
fn i128_scval(value: i128) -> stellar_xdr::curr::ScVal {
    stellar_xdr::curr::ScVal::I128(stellar_xdr::curr::Int128Parts {
        hi: (value >> 64) as i64,
        lo: value as u64,
    })
}

/// Run the compliance and velocity gates a real `transfer` would execute.
///
/// Each check is best-effort: a failed read adds an `RpcUnavailable`
/// diagnostic rather than turning a successful simulation into a 503, so the
/// caller still receives the exact resource numbers they asked for.
async fn preflight(
    rpc: &RpcClient,
    state: &AppState,
    asset: &crate::models::Asset,
    from: &str,
    to: &str,
    amount: i128,
    latest_ledger: u32,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    if asset.paused {
        diagnostics.push(Diagnostic::AssetPaused { asset_id: asset.id });
    }

    for (role, address) in [("from", from), ("to", to)] {
        match rpc
            .read(
                &asset.compliance_contract,
                "is_allowed",
                vec![address_scval(address).expect("validated")],
            )
            .await
        {
            Ok(outcome) if outcome.value == serde_json::Value::Bool(false) => {
                diagnostics.push(if role == "from" {
                    Diagnostic::SenderNotCompliant {
                        address: address.to_string(),
                    }
                } else {
                    Diagnostic::RecipientNotCompliant {
                        address: address.to_string(),
                    }
                });
            }
            Ok(_) => {}
            Err(error) => diagnostics.push(Diagnostic::RpcUnavailable {
                detail: format!("is_allowed({role}): {error}"),
            }),
        }

        // `get_record` exposes expiry/status. An expired or suspended KYC
        // record is the concrete reason `is_allowed` returns false.
        match rpc
            .read(
                &asset.compliance_contract,
                "get_record",
                vec![address_scval(address).expect("validated")],
            )
            .await
        {
            Ok(outcome) => {
                let record = outcome.value;
                let expires_at = record
                    .get("expires_at")
                    .and_then(|v| v.as_str())
                    .and_then(|v| v.parse::<u32>().ok())
                    .or_else(|| {
                        record
                            .get("expires_at")
                            .and_then(|v| v.as_u64())
                            .map(|v| v as u32)
                    });
                if expires_at.is_some_and(|expires| expires <= latest_ledger) {
                    diagnostics.push(Diagnostic::KycExpired {
                        address: address.to_string(),
                    });
                }
                let status = record
                    .get("status")
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                if status.contains("Suspended") {
                    diagnostics.push(Diagnostic::FrozenBalance {
                        address: address.to_string(),
                    });
                }
            }
            Err(_) => {} // `get_record` may legitimately be absent on older deployments.
        }
    }

    // Velocity: on-chain cap (get_velocity_config) vs the local rolling 24h
    // volume plus the candidate transfer. The local cap is a fallback for
    // deployments without the velocity extension.
    let observed = state
        .velocity
        .volume_24h(&asset.token_contract, Utc::now())
        .saturating_add(amount);
    let cap = rpc
        .read(&asset.compliance_contract, "get_velocity_config", vec![])
        .await
        .ok()
        .and_then(|outcome| {
            outcome
                .value
                .as_array()
                .and_then(|values| values.get(1))
                .and_then(|v| v.as_str())
                .and_then(|v| v.parse::<i128>().ok())
        })
        .or_else(|| {
            std::env::var("RWA_SIMULATE_VELOCITY_CAP")
                .ok()
                .and_then(|v| v.parse::<i128>().ok())
        });
    if let Some(cap) = cap {
        if observed > cap {
            diagnostics.push(Diagnostic::VelocityCapExceeded {
                observed: observed.to_string(),
                cap: cap.to_string(),
            });
        }
    }

    diagnostics
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::post,
        Router,
    };
    use serde_json::json;
    use tower::ServiceExt as _;

    use super::*;
    use crate::routes::test_support::{asset, state_with};

    #[test]
    fn intent_and_envelope_requests_parse() {
        let intent: SimulateRequest = serde_json::from_value(json!({
            "action": "transfer",
            "asset_id": 7,
            "from": "GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA",
            "to": "GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA",
            "amount": "100"
        }))
        .unwrap();
        assert!(matches!(
            intent,
            SimulateRequest::Intent { asset_id: 7, .. }
        ));

        let tx: SimulateRequest = serde_json::from_value(json!({"tx": "AAAAAg"})).unwrap();
        assert!(matches!(tx, SimulateRequest::Transaction { .. }));
    }

    #[tokio::test]
    async fn invalid_envelope_is_a_400_without_calling_rpc() {
        let app = Router::new()
            .route("/v1/simulate", post(simulate_handler))
            .with_state(state_with(crate::indexer::Snapshot::default()));

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/simulate")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"tx":"not-xdr"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn unknown_asset_intent_is_a_404() {
        let mut snapshot = crate::indexer::Snapshot::default();
        snapshot.assets.push(asset(7));
        let app = Router::new()
            .route("/v1/simulate", post(simulate_handler))
            .with_state(state_with(snapshot));

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/simulate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"action":"transfer","asset_id":999,"from":"GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA","to":"GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA","amount":"1"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn i128_encoding_uses_two_limbs() {
        let value = i128_scval(-1);
        match value {
            stellar_xdr::curr::ScVal::I128(parts) => {
                assert_eq!(parts.hi, -1);
                assert_eq!(parts.lo, u64::MAX);
            }
            other => panic!("expected I128, got {other:?}"),
        }
    }

    #[test]
    fn diagnostic_codes_are_snake_case() {
        let diagnostic = Diagnostic::KycExpired {
            address: "GABC".to_string(),
        };
        assert_eq!(
            serde_json::to_value(diagnostic).unwrap(),
            json!({"code": "kyc_expired", "address": "GABC"})
        );
    }

    #[test]
    fn mock_rpc_cost_payload_parses_string_and_number_fields() {
        let cost: crate::indexer::rpc_client::SimulationCost = serde_json::from_value(json!({
            "cpuInsns": "1234",
            "memBytes": 5678,
            "footprint": {"readBytes": "10", "writeBytes": 20}
        }))
        .unwrap();
        assert_eq!(cost.cpu_instructions(), 1234);
        assert_eq!(cost.memory_bytes(), 5678);
        assert_eq!(cost.footprint().read_bytes(), 10);
        assert_eq!(cost.footprint().write_bytes(), 20);
    }
}
