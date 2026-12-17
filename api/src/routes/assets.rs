//! `GET /assets` and `GET /assets/:id`.

use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde::Deserialize;

use super::ApiError;
use crate::analytics::velocity::AssetAnalytics;
use crate::indexer::AppState;

const DEFAULT_PAGE_SIZE: usize = 50;
const MAX_PAGE_SIZE: usize = 100;

/// Optional filters and pagination for the asset list.
#[derive(Debug, Deserialize)]
pub struct AssetQuery {
    /// Filter by asset class, e.g. `real_estate`.
    pub asset_type: Option<String>,
    /// Filter by active status.
    pub active: Option<bool>,
    /// Skip the first `offset` matching assets.
    #[serde(default)]
    pub offset: Option<usize>,
    /// Limit the number of matching assets returned. Defaults to 50 and is capped at 100.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Restrict each asset object to a comma-separated set of fields.
    #[serde(default)]
    pub fields: Option<String>,
}

fn apply_fieldset(value: &serde_json::Value, requested: Option<&str>) -> serde_json::Value {
    let Some(fields) = requested.map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|field| !field.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    }) else {
        return value.clone();
    };

    if fields.is_empty() {
        return value.clone();
    }

    let object = value
        .as_object()
        .expect("asset payload should be an object");
    let mut selected = serde_json::Map::new();
    for field in fields {
        if let Some(value) = object.get(&field) {
            selected.insert(field, value.clone());
        }
    }
    serde_json::Value::Object(selected)
}

/// All tokenized assets with valuation, supply and holder counts.
///
/// Supports optional `?asset_type=`, `?active=`, `?offset=`, `?limit=` and
/// `?fields=` query filters.
#[utoipa::path(
    get,
    path = "/v1/assets",
    tag = "Assets",
    params(
        ("asset_type" = Option<String>, Query, description = "Filter by asset class"),
        ("active" = Option<bool>, Query, description = "Filter by active status"),
        ("offset" = Option<usize>, Query, description = "Skip matching assets"),
        ("limit" = Option<usize>, Query, description = "Maximum number of assets"),
        ("fields" = Option<String>, Query, description = "Comma-separated sparse fieldset")
    ),
    responses(
        (status = 200, description = "Tokenized asset list"),
        (status = 400, description = "Invalid query")
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Query(query): Query<AssetQuery>,
) -> Json<serde_json::Value> {
    let snap = state.snapshot();
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE).min(MAX_PAGE_SIZE);
    let assets = snap
        .assets
        .into_iter()
        .filter(|a| {
            query
                .asset_type
                .as_deref()
                .is_none_or(|t| a.asset_type == t)
        })
        .filter(|a| query.active.is_none_or(|active| a.active == active))
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();

    let payload = if query.fields.is_some() {
        serde_json::Value::Array(
            assets
                .iter()
                .map(|asset| {
                    apply_fieldset(
                        &serde_json::to_value(asset).expect("asset serializes"),
                        query.fields.as_deref(),
                    )
                })
                .collect(),
        )
    } else {
        serde_json::to_value(assets).expect("asset list serializes")
    };

    Json(payload)
}

/// Query for `GET /assets/:id/events`.
#[derive(Debug, Deserialize)]
pub struct AssetEventsQuery {
    /// When `true`, include parsed Soroban diagnostic events (issue #8) for
    /// this asset's most recent index refresh. Defaults to `false` — plain
    /// contract events (`Asset`'s companion `/v1/events` feed) are the
    /// default view; diagnostics are debugging-oriented and opt-in.
    #[serde(default)]
    pub include_diagnostics: bool,
    /// Skip this many diagnostic events when paging.
    pub offset: Option<usize>,
    /// Maximum diagnostic events returned. Omitted means no additional cap.
    pub limit: Option<usize>,
}

/// Diagnostic events captured for a single asset by its registry id.
///
/// `?include_diagnostics=true` is required to populate `diagnostics`;
/// otherwise it's returned empty so the endpoint's shape stays stable
/// regardless of the query flag.
#[utoipa::path(get, path="/v1/assets/{id}/events", tag="Assets", responses((status=200, description="Asset events"), (status=404, description="Asset not found")))]
pub async fn events(
    State(state): State<AppState>,
    Path(id): Path<u64>,
    Query(query): Query<AssetEventsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let snap = state.snapshot();
    snap.asset(id)
        .ok_or_else(|| ApiError::NotFound(format!("no asset with id {id}")))?;

    let diagnostics = if query.include_diagnostics {
        snap.diagnostics.get(&id).cloned().unwrap_or_default()
    } else {
        Vec::new()
    };
    let offset = query.offset.unwrap_or(0).min(diagnostics.len());
    let diagnostics = diagnostics
        .into_iter()
        .skip(offset)
        .take(query.limit.unwrap_or(usize::MAX).min(1000))
        .collect::<Vec<_>>();

    Ok(Json(serde_json::json!({
        "asset_id": id,
        "diagnostics": diagnostics,
    })))
}

/// Full detail for a single asset by its registry id.
#[utoipa::path(
    get,
    path = "/v1/assets/{id}",
    tag = "Assets",
    params(("id" = u64, Path, description = "Asset registry id")),
    responses(
        (status = 200, description = "Asset detail", body = crate::models::Asset),
        (status = 404, description = "Asset not found")
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<u64>,
    Query(query): Query<AssetQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let snap = state.snapshot();
    let asset = snap
        .asset(id)
        .cloned()
        .ok_or_else(|| ApiError::NotFound(format!("no asset with id {id}")))?;
    let payload = apply_fieldset(
        &serde_json::to_value(&asset).expect("asset serializes"),
        query.fields.as_deref(),
    );
    Ok(Json(payload))
}

/// Query parameters for `GET /assets/:id/metrics/analytics`.
#[derive(Debug, Deserialize)]
pub struct AssetAnalyticsQuery {
    /// Window duration: "1h", "24h", "7d", "30d" (defaults to "24h").
    pub window: Option<String>,
    /// Window type: "sliding" | "tumbling" (defaults to "sliding").
    pub window_type: Option<String>,
    /// Limit for historical window data points (defaults to 50, capped at 100).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Pre-computed sliding and tumbling window analytics for an asset.
///
/// Backs `GET /assets/:id/metrics/analytics` (Issue #96).
#[utoipa::path(get, path="/v1/assets/{id}/metrics/analytics", tag="Analytics", responses((status=200, description="Asset velocity analytics"), (status=404, description="Asset not found")))]
pub async fn analytics(
    State(state): State<AppState>,
    Path(id): Path<u64>,
    Query(query): Query<AssetAnalyticsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let snap = state.snapshot();
    let asset = snap
        .asset(id)
        .ok_or_else(|| ApiError::NotFound(format!("no asset with id {id}")))?;

    let result = state
        .stream_processor
        .get_analytics(
            id,
            &asset.symbol,
            query.window.as_deref(),
            query.window_type.as_deref(),
            query.limit.unwrap_or(50),
        )
        .await;

    Ok(Json(
        serde_json::to_value(&result).expect("analytics response serializes"),
    ))
}

/// Holder concentration (Gini, HHI) and 24h transaction velocity for an asset.
///
/// Backs `GET /assets/:id/analytics` (issue #160).
#[utoipa::path(get, path="/v1/assets/{id}/analytics", tag="Analytics", responses((status=200, description="Concentration analytics"), (status=404, description="Asset not found")))]
pub async fn concentration_analytics(
    State(state): State<AppState>,
    Path(id): Path<u64>,
) -> Result<Json<AssetAnalytics>, ApiError> {
    let snap = state.snapshot();
    let asset = snap
        .asset(id)
        .ok_or_else(|| ApiError::NotFound(format!("no asset with id {id}")))?;
    let holders = snap.holders.get(&id).map_or(&[][..], Vec::as_slice);
    Ok(Json(AssetAnalytics::compute(
        asset,
        holders,
        &state.velocity,
        chrono::Utc::now(),
    )))
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::get,
        Router,
    };
    use tower::ServiceExt as _;

    use crate::indexer::AppState;
    use crate::models::{ApiErrorBody, Asset};

    fn test_router() -> Router {
        let state = AppState::for_test_empty();
        Router::new()
            .route("/assets/:id", get(super::detail))
            .with_state(state)
    }

    fn stub_asset(id: u64, asset_type: &str, active: bool) -> Asset {
        Asset {
            id,
            token_contract: format!("CONTRACT{id}"),
            issuer: format!("ISSUER{id}"),
            name: format!("Asset {id}"),
            symbol: format!("TKN{id}"),
            asset_type: asset_type.to_string(),
            description: String::new(),
            valuation_cents: "0".to_string(),
            valuation_usd: 0.0,
            decimals: 7,
            total_supply: "0".to_string(),
            holders: 0,
            active,
            paused: false,
            compliance_contract: format!("COMPLIANCE{id}"),
            created_at_ledger: 1,
            indexed_at_ledger: 1,
            index_error: None,
        }
    }

    fn list_router(assets: Vec<Asset>) -> Router {
        let state = AppState::with_assets(assets);
        Router::new()
            .route("/assets", get(super::list))
            .with_state(state)
    }

    async fn get_assets(app: Router, uri: &str) -> Vec<Asset> {
        let resp = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 from {uri}, got {}",
            resp.status()
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("failed to parse asset list JSON from {uri}: {e}"))
    }

    #[tokio::test]
    async fn get_asset_by_unknown_id_returns_404() {
        let app = test_router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/99999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let error: ApiErrorBody = serde_json::from_slice(&body).unwrap();
        assert_eq!(error.error, "not_found");
        assert!(error.message.contains("99999"));
    }

    #[tokio::test]
    async fn filter_by_asset_type_returns_matching_assets() {
        let assets = vec![
            stub_asset(1, "real_estate", true),
            stub_asset(2, "real_estate", false),
            stub_asset(3, "bond", true),
        ];
        let result = get_assets(list_router(assets), "/assets?asset_type=real_estate").await;
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|a| a.asset_type == "real_estate"));
    }

    #[tokio::test]
    async fn filter_by_asset_type_is_exact_match_and_case_sensitive() {
        let assets = vec![
            stub_asset(1, "real_estate", true),
            stub_asset(2, "Real_Estate", true),
            stub_asset(3, "bond", true),
        ];
        let result = get_assets(list_router(assets), "/assets?asset_type=real_estate").await;
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, 1);
    }

    #[tokio::test]
    async fn filter_by_active_returns_only_active_assets() {
        let assets = vec![
            stub_asset(1, "real_estate", true),
            stub_asset(2, "bond", true),
            stub_asset(3, "real_estate", false),
        ];
        let result = get_assets(list_router(assets), "/assets?active=true").await;
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|a| a.active));
    }

    #[tokio::test]
    async fn filter_by_asset_type_and_active_combined_applies_both_filters() {
        let assets = vec![
            stub_asset(1, "real_estate", true),
            stub_asset(2, "real_estate", false),
            stub_asset(3, "bond", true),
        ];
        let result = get_assets(
            list_router(assets),
            "/assets?asset_type=real_estate&active=true",
        )
        .await;
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, 1);
        assert!(result.iter().all(|asset| asset.asset_type == "real_estate"));
        assert!(result.iter().all(|asset| asset.active));
    }

    #[tokio::test]
    async fn limit_and_offset_paginate_assets() {
        let assets = vec![
            stub_asset(1, "real_estate", true),
            stub_asset(2, "real_estate", true),
            stub_asset(3, "real_estate", true),
            stub_asset(4, "real_estate", true),
        ];
        let result = get_assets(list_router(assets), "/assets?offset=1&limit=2").await;
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].id, 2);
        assert_eq!(result[1].id, 3);
    }

    #[tokio::test]
    async fn sparse_fieldset_restricts_asset_fields() {
        let assets = vec![stub_asset(1, "real_estate", true)];
        let app = list_router(assets);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets?fields=id,name,active")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
        let keys: Vec<_> = value[0].as_object().unwrap().keys().cloned().collect();
        assert!(keys.contains(&"id".to_string()));
        assert!(keys.contains(&"name".to_string()));
        assert!(keys.contains(&"active".to_string()));
        assert!(!keys.contains(&"issuer".to_string()));
    }

    #[tokio::test]
    async fn sparse_fieldset_restricts_single_asset_detail() {
        let asset = stub_asset(1, "real_estate", true);
        let state = AppState::with_assets(vec![asset]);
        let app = Router::new()
            .route("/assets/:id", get(super::detail))
            .with_state(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/1?fields=id,name,token_contract")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        assert!(keys.contains(&"id".to_string()));
        assert!(keys.contains(&"name".to_string()));
        assert!(keys.contains(&"token_contract".to_string()));
        assert!(!keys.contains(&"description".to_string()));
    }

    #[tokio::test]
    async fn limit_is_clamped_to_max_page_size() {
        let assets = (1..=150)
            .map(|id| stub_asset(id, "real_estate", true))
            .collect();
        let result = get_assets(list_router(assets), "/assets?limit=1000").await;
        assert_eq!(result.len(), 100);
    }

    // #194 – non-numeric asset id returns 400, not 404
    #[tokio::test]
    async fn get_asset_by_non_numeric_id_returns_400() {
        let app = test_router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/abc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "non-numeric id 'abc' should return 400, not {}",
            response.status()
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        // The body must mention the offending parameter so clients can diagnose
        // the error without consulting the API documentation.
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("id") || text.contains("abc"),
            "400 body should name the offending parameter; got: {text}"
        );
    }

    // #195 – boundary ids (0 and u64::MAX) return 404 cleanly without panicking
    #[tokio::test]
    async fn get_asset_by_id_zero_returns_404() {
        let app = test_router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "id=0 should return 404, not {}",
            response.status()
        );
    }

    #[tokio::test]
    async fn get_asset_by_id_u64_max_returns_404() {
        let app = test_router();
        let uri = format!("/assets/{}", u64::MAX);
        let response = app
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "id=u64::MAX should return 404, not {}",
            response.status()
        );
    }

    // #196 – GET /assets/:id response field set matches the OpenAPI schema
    #[tokio::test]
    async fn get_asset_by_id_returns_stable_field_set() {
        use crate::indexer::Snapshot;
        use crate::routes::test_support;
        use std::collections::BTreeSet;

        let asset = stub_asset(1, "real_estate", true);
        let state = test_support::state_with(Snapshot {
            assets: vec![asset],
            ..Snapshot::default()
        });
        let app = Router::new()
            .route("/assets/:id", get(super::detail))
            .with_state(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).expect("response must be valid JSON");

        let actual_keys: BTreeSet<String> = value
            .as_object()
            .expect("response must be a JSON object")
            .keys()
            .cloned()
            .collect();

        // Required fields defined in the OpenAPI schema for an Asset.
        let expected_keys: BTreeSet<String> = [
            "id",
            "token_contract",
            "issuer",
            "name",
            "symbol",
            "asset_type",
            "description",
            "valuation_cents",
            "valuation_usd",
            "decimals",
            "total_supply",
            "holders",
            "active",
            "paused",
            "compliance_contract",
            "created_at_ledger",
            "indexed_at_ledger",
            "index_error",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let missing: Vec<_> = expected_keys.difference(&actual_keys).collect();
        let extra: Vec<_> = actual_keys.difference(&expected_keys).collect();
        assert!(
            missing.is_empty(),
            "response is missing required fields: {missing:?}"
        );
        assert!(
            extra.is_empty(),
            "response contains unexpected fields (schema drift): {extra:?}"
        );
    }

    // #197 – GET /assets returns [] (empty array) not null when no assets exist
    #[tokio::test]
    async fn list_assets_returns_empty_array_not_null_when_no_assets() {
        let app = list_router(vec![]);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).expect("response must be valid JSON");

        assert!(
            value.is_array(),
            "empty asset list must serialize as a JSON array, not null or object; got: {value}"
        );
        assert_eq!(
            value.as_array().unwrap().len(),
            0,
            "empty asset list must be an empty array []"
        );
    }

    // Issue #8 — GET /assets/:id/events?include_diagnostics=true
    #[tokio::test]
    async fn events_returns_diagnostics_only_when_requested() {
        use crate::indexer::Snapshot;
        use crate::models::DiagnosticEventRecord;
        use crate::routes::test_support;
        use std::collections::HashMap;

        let record = DiagnosticEventRecord {
            contract: Some("CCONTRACT".to_string()),
            event_type: "lockup".to_string(),
            topics: vec![serde_json::json!("lockup")],
            data: serde_json::json!("1000"),
            in_successful_contract_call: true,
            error_code: None,
        };
        let state = test_support::state_with(Snapshot {
            assets: vec![stub_asset(1, "real_estate", true)],
            diagnostics: HashMap::from([(1, vec![record])]),
            ..Snapshot::default()
        });
        let app = Router::new()
            .route("/assets/:id/events", get(super::events))
            .with_state(state);

        // Without the flag: diagnostics stays empty.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/1/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["diagnostics"].as_array().unwrap().len(), 0);

        // With the flag: the captured diagnostic event comes back.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/1/events?include_diagnostics=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let diagnostics = value["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0]["event_type"], "lockup");
    }

    #[tokio::test]
    async fn events_for_unknown_asset_returns_404() {
        use crate::routes::test_support;
        let state = test_support::state_with(crate::indexer::Snapshot::default());
        let app = Router::new()
            .route("/assets/:id/events", get(super::events))
            .with_state(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/99999/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn analytics_returns_precomputed_window_metrics() {
        let asset = stub_asset(1, "real_estate", true);
        let state = AppState::with_assets(vec![asset]);
        let app = Router::new()
            .route("/assets/:id/metrics/analytics", get(super::analytics))
            .with_state(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/1/metrics/analytics?window=24h&window_type=sliding")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["asset_id"], 1);
        assert_eq!(val["symbol"], "TKN1");
        assert!(val["current_window"].is_object());
        assert_eq!(val["current_window"]["window_duration"], "24h");
    }

    #[tokio::test]
    async fn concentration_analytics_reports_metrics_and_404s_unknown_assets() {
        let state = AppState::with_assets(vec![stub_asset(1, "real_estate", true)]);
        let app = Router::new()
            .route("/assets/:id/analytics", get(super::concentration_analytics))
            .with_state(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/1/analytics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["asset_id"], 1);
        assert_eq!(val["holder_count"], 0);
        assert!(val["gini_coefficient"].is_null());
        assert_eq!(val["volume_24h"], "0");

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/assets/2/analytics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
