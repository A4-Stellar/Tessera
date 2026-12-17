//! `GET /assets/:id/holders`.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};

use super::privacy::{api_key, privacy_headers};
use super::ApiError;
use crate::analytics::differential_privacy::{
    clipped_transfer_volume_24h, Aggregate, PrivateEndpoint,
};
use std::collections::BTreeMap;

use crate::indexer::{parse_i128, xdr_parser::split_available_and_frozen, AppState};
use crate::models::{AddressHolding, Event};

const DEFAULT_PAGE_SIZE: usize = 50;
const MAX_PAGE_SIZE: usize = 100;

#[derive(Debug, Deserialize)]
pub struct HolderQuery {
    /// Skip the first `offset` holders.
    #[serde(default)]
    pub offset: Option<usize>,
    /// Limit the number of holders returned. Defaults to 50 and is capped at 100.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Rebuild holders as of this ledger sequence instead of the latest.
    #[serde(default)]
    pub at_ledger: Option<u32>,
}

/// API response row for `GET /assets/:id/holders`, exposing total `balance`
/// alongside court-order `frozen_balance` and transferable `available_balance`
/// (Issue #542).
#[derive(Debug, Clone, Serialize)]
pub struct HolderBalanceView {
    pub address: String,
    /// Total balance in base units (raw i128, as a string) — includes frozen shares.
    pub balance: String,
    /// Transferable balance (`balance - frozen_balance`).
    pub available_balance: String,
    /// Balance locked by an active court-order partial freeze.
    pub frozen_balance: String,
    /// Share of total supply, 0–100 with two decimals.
    pub share_percent: f64,
}

fn frozen_balances_for_contract(
    events: &[Event],
    token_contract: &str,
    at_ledger: Option<u32>,
) -> BTreeMap<String, i128> {
    let mut frozen: BTreeMap<String, i128> = BTreeMap::new();
    for event in events {
        if event.contract != token_contract {
            continue;
        }
        if let Some(limit_ledger) = at_ledger {
            if event.ledger > limit_ledger {
                continue;
            }
        }
        if event.event_type == "freeze" {
            let account = event.data["account"]
                .as_str()
                .or_else(|| event.data["address"].as_str());
            let amount = event.data["frozen_amount"]
                .as_str()
                .map(parse_i128)
                .or_else(|| event.data["frozen_amount"].as_i64().map(i128::from));
            if let (Some(addr), Some(amt)) = (account, amount) {
                frozen.insert(addr.to_string(), amt.max(0));
            }
        }
    }
    frozen
}

/// Holder list for an asset, sorted by balance descending.
#[utoipa::path(
    get,
    path = "/v1/assets/{id}/holders",
    tag = "Holders",
    params(("id" = u64, Path, description = "Asset registry id")),
    responses(
        (status = 200, description = "Asset holders", body = Vec<Holder>),
        (status = 404, description = "Asset not found")
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<u64>,
    Query(query): Query<HolderQuery>,
) -> Result<Json<Vec<HolderBalanceView>>, ApiError> {
    let snap = state.snapshot();
    let Some(asset) = snap.asset(id) else {
        return Err(ApiError::NotFound(format!("no asset with id {id}")));
    };
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE).min(MAX_PAGE_SIZE);
    let all = match query.at_ledger {
        Some(ledger) => {
            let events = super::time_travel::events_through(&snap.events, &asset.token_contract, ledger)
                .map_err(|e| ApiError::Unavailable(format!("archive read failed: {e:?}")))?;
            super::time_travel::holders_at(&events, &asset.token_contract, &asset.total_supply, ledger)
        }
        None => snap.holders.get(&id).cloned().unwrap_or_default(),
    };
    let frozen_map = frozen_balances_for_contract(&snap.events, &asset.token_contract, query.at_ledger);
    let holders = all
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|h| {
            let total = parse_i128(&h.balance);
            let raw_frozen = frozen_map.get(&h.address).copied().unwrap_or(0);
            let (available, frozen) = split_available_and_frozen(total, raw_frozen);
            HolderBalanceView {
                address: h.address,
                balance: h.balance,
                available_balance: available.to_string(),
                frozen_balance: frozen.to_string(),
                share_percent: h.share_percent,
            }
        })
        .collect();
    Ok(Json(holders))
}

/// `?view=` selector for `GET /assets/:id/holders`.
#[derive(Debug, Default, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum HolderView {
    /// One row per holder (default).
    #[default]
    List,
    /// Differentially private aggregates over the holder set (issue #26).
    Aggregate,
}

#[derive(Debug, Default, Deserialize)]
pub struct HolderViewQuery {
    #[serde(default)]
    pub view: HolderView,
}

/// Differentially private holder aggregates for one asset.
#[derive(Debug, Serialize)]
pub struct HolderAggregates {
    pub asset_id: u64,
    /// Number of holders, released with `Lap(1/ε')`.
    pub holder_count: usize,
    /// 24 h transfer volume in base units (string, like other balances),
    /// released with `Lap(C/ε')` over per-sender volumes clipped to `C`.
    pub transfer_volume_24h: String,
    /// `true` when the values above carry differential-privacy noise.
    pub noisy: bool,
}

/// Aggregates `?view=aggregate` releases under differential privacy.
const PRIVATE_AGGREGATES: usize = 2;

/// Route handler for `GET /assets/:id/holders`: the row-level list, or with
/// `?view=aggregate` the differentially private aggregates.
pub async fn list_or_aggregate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Query(view): Query<HolderViewQuery>,
    query: Query<HolderQuery>,
) -> Response {
    match view.view {
        HolderView::List => list(State(state), Path(id), query).await.into_response(),
        HolderView::Aggregate => aggregate(state, &headers, id).await,
    }
}

async fn aggregate(state: AppState, headers: &HeaderMap, id: u64) -> Response {
    let snap = state.snapshot();
    let Some(asset) = snap.asset(id) else {
        return ApiError::NotFound(format!("no asset with id {id}")).into_response();
    };
    let holder_count = snap.holders.get(&id).map_or(0, Vec::len);
    let bounds = state.privacy.config.bounds;
    let volume = clipped_transfer_volume_24h(
        &snap.events,
        &asset.token_contract,
        chrono::Utc::now(),
        bounds.transfer_volume_clip,
    );

    let query = match state
        .privacy
        .begin(
            PrivateEndpoint::Holders,
            api_key(headers),
            PRIVATE_AGGREGATES,
        )
        .await
    {
        Ok(query) => query,
        Err(rejection) => return rejection.into_response(),
    };
    let Some(query) = query else {
        return Json(HolderAggregates {
            asset_id: id,
            holder_count,
            transfer_volume_24h: format!("{volume:.0}"),
            noisy: false,
        })
        .into_response();
    };
    let mut rng = rand::rng();
    let body = HolderAggregates {
        asset_id: id,
        holder_count: query.release_count(Aggregate::HolderCount, holder_count, &mut rng),
        transfer_volume_24h: format!(
            "{:.0}",
            query
                .release(Aggregate::TransferVolume, volume, &mut rng)
                .round()
        ),
        noisy: true,
    };
    (privacy_headers(&query), Json(body)).into_response()
}

/// Portfolio of assets held by a single address, sorted by balance descending.
#[utoipa::path(get, path="/v1/holders/{address}", tag="Holders", responses((status=200, description="Address holdings", body=Vec<AddressHolding>), (status=404, description="Address not found")))]
pub async fn by_address(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> Result<Json<Vec<AddressHolding>>, ApiError> {
    let snap = state.snapshot();
    let mut holdings = Vec::new();

    for (asset_id, holders) in &snap.holders {
        if let Some(holder) = holders.iter().find(|h| h.address == address) {
            if let Some(asset) = snap.asset(*asset_id) {
                holdings.push(AddressHolding {
                    address: holder.address.clone(),
                    asset_id: *asset_id,
                    asset_name: asset.name.clone(),
                    symbol: asset.symbol.clone(),
                    balance: holder.balance.clone(),
                    share_percent: holder.share_percent,
                });
            }
        }
    }

    holdings.sort_by(|a, b| {
        b.balance
            .parse::<i128>()
            .unwrap_or_default()
            .cmp(&a.balance.parse::<i128>().unwrap_or_default())
    });

    Ok(Json(holdings))
}

/// Compliance view for a single address, showing which assets it currently holds.
#[utoipa::path(get, path="/v1/holders/{address}/compliance", tag="Compliance", responses((status=200, description="Address compliance", body=Vec<crate::models::AddressCompliance>)))]
pub async fn by_address_compliance(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> Result<Json<Vec<crate::models::AddressCompliance>>, ApiError> {
    let snap = state.snapshot();
    let mut entries = Vec::new();

    for (asset_id, holders) in &snap.holders {
        if let Some(holder) = holders.iter().find(|h| h.address == address) {
            if let Some(asset) = snap.asset(*asset_id) {
                entries.push(crate::models::AddressCompliance {
                    address: holder.address.clone(),
                    asset_id: *asset_id,
                    asset_name: asset.name.clone(),
                    symbol: asset.symbol.clone(),
                    balance: holder.balance.clone(),
                    status: "approved".to_string(),
                    allowed: true,
                });
            }
        }
    }

    entries.sort_by(|a, b| {
        b.balance
            .parse::<i128>()
            .unwrap_or_default()
            .cmp(&a.balance.parse::<i128>().unwrap_or_default())
    });

    Ok(Json(entries))
}

#[cfg(test)]
mod tests {
    use axum::extract::{Path, Query, State};

    use super::{by_address, list, HolderQuery};
    use crate::indexer::Snapshot;
    use crate::routes::test_support::{asset, state_with};
    use crate::routes::ApiError;

    #[tokio::test]
    async fn missing_asset_is_404() {
        let state = state_with(Snapshot::default());

        let err = list(
            State(state),
            Path(42),
            Query(HolderQuery {
                offset: None,
                limit: None,
                at_ledger: None,
            }),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn present_asset_with_no_holders_is_empty_array() {
        let mut snap = Snapshot::default();
        snap.assets.push(asset(1));
        let state = state_with(snap);

        let holders = list(
            State(state),
            Path(1),
            Query(HolderQuery {
                offset: None,
                limit: None,
                at_ledger: None,
            }),
        )
        .await
        .expect("asset exists")
        .0;

        assert!(holders.is_empty());
    }

    #[tokio::test]
    async fn pagination_works_for_holders() {
        let mut snap = Snapshot::default();
        snap.assets.push(asset(1));
        snap.holders.insert(
            1,
            vec![
                crate::models::Holder {
                    address: "a".to_string(),
                    balance: "1".to_string(),
                    share_percent: 10.0,
                },
                crate::models::Holder {
                    address: "b".to_string(),
                    balance: "2".to_string(),
                    share_percent: 20.0,
                },
                crate::models::Holder {
                    address: "c".to_string(),
                    balance: "3".to_string(),
                    share_percent: 30.0,
                },
            ],
        );
        let state = state_with(snap);

        let holders = list(
            State(state),
            Path(1),
            Query(HolderQuery {
                offset: Some(1),
                limit: Some(2),
                at_ledger: None,
            }),
        )
        .await
        .expect("asset exists")
        .0;

        assert_eq!(holders.len(), 2);
        assert_eq!(holders[0].address, "b");
        assert_eq!(holders[1].address, "c");
    }

    #[tokio::test]
    async fn address_holding_lookup_returns_matching_assets() {
        let mut snap = Snapshot::default();
        snap.assets.push(asset(1));
        snap.assets.push(asset(2));
        snap.holders.insert(
            1,
            vec![crate::models::Holder {
                address: "GADDRESS".to_string(),
                balance: "250".to_string(),
                share_percent: 25.0,
            }],
        );
        snap.holders.insert(
            2,
            vec![crate::models::Holder {
                address: "GADDRESS".to_string(),
                balance: "100".to_string(),
                share_percent: 10.0,
            }],
        );
        let state = state_with(snap);

        let holdings = by_address(State(state), Path("GADDRESS".to_string()))
            .await
            .expect("address lookup should succeed")
            .0;

        assert_eq!(holdings.len(), 2);
        assert_eq!(holdings[0].asset_id, 1);
        assert_eq!(holdings[1].asset_id, 2);
    }

    #[tokio::test]
    async fn list_exposes_available_vs_frozen_balance_from_freeze_events() {
        let mut snap = Snapshot::default();
        let a = asset(1);
        let token_contract = a.token_contract.clone();
        snap.assets.push(a);
        snap.holders.insert(
            1,
            vec![
                crate::models::Holder {
                    address: "GALICE".to_string(),
                    balance: "1000".to_string(),
                    share_percent: 60.0,
                },
                crate::models::Holder {
                    address: "GBOB".to_string(),
                    balance: "500".to_string(),
                    share_percent: 40.0,
                },
            ],
        );
        snap.events.push(crate::models::Event {
            id: 1,
            contract: token_contract,
            event_type: "freeze".to_string(),
            ledger: 120,
            timestamp: None,
            data: serde_json::json!({
                "account": "GALICE",
                "frozen_amount": "600",
            }),
        });
        let state = state_with(snap);

        let holders = list(
            State(state),
            Path(1),
            Query(HolderQuery {
                offset: None,
                limit: None,
                at_ledger: None,
            }),
        )
        .await
        .expect("asset exists")
        .0;

        assert_eq!(holders.len(), 2);
        assert_eq!(holders[0].address, "GALICE");
        assert_eq!(holders[0].balance, "1000");
        assert_eq!(holders[0].frozen_balance, "600");
        assert_eq!(holders[0].available_balance, "400");
        assert_eq!(holders[1].address, "GBOB");
        assert_eq!(holders[1].balance, "500");
        assert_eq!(holders[1].frozen_balance, "0");
        assert_eq!(holders[1].available_balance, "500");
    }
}
