//! Historical holder state for `GET /assets/:id/holders?at_ledger=N`.
//!
//! Balances are rebuilt by replaying the indexer's `transfer` event deltas for
//! the asset's token contract up to and including the requested ledger.

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use super::ApiError;
use crate::indexer::{
    archive, parse_i128, ratio_percent,
    state_reconstitution::{CanonicalSha256Hasher, StateCommitmentHasher, StateEntries},
    AppState,
};
use crate::models::{Event, Holder};

/// Holders (balance > 0, sorted by balance descending) as of `at_ledger`.
pub fn holders_at(
    events: &[Event],
    token_contract: &str,
    total_supply: &str,
    at_ledger: u32,
) -> Vec<Holder> {
    let mut balances: BTreeMap<&str, i128> = BTreeMap::new();
    for event in events {
        if event.contract != token_contract
            || event.event_type != "transfer"
            || event.ledger > at_ledger
        {
            continue;
        }
        let amount = event.data["amount"].as_str().map_or(0, parse_i128);
        if amount < 0 {
            continue;
        }
        if let Some(from) = event.data["from"].as_str() {
            let balance = balances.entry(from).or_insert(0);
            *balance = balance.saturating_sub(amount);
        }
        if let Some(to) = event.data["to"].as_str() {
            let balance = balances.entry(to).or_insert(0);
            *balance = balance.saturating_add(amount);
        }
    }

    let supply = parse_i128(total_supply);
    let mut holders: Vec<Holder> = balances
        .into_iter()
        .filter(|(_, balance)| *balance > 0)
        .map(|(address, balance)| Holder {
            address: address.to_string(),
            balance: balance.to_string(),
            share_percent: ratio_percent(balance, supply),
        })
        .collect();
    holders.sort_by_key(|h| std::cmp::Reverse(parse_i128(&h.balance)));
    holders
}

#[derive(Debug, Deserialize)]
pub struct TimeTravelQuery {
    /// Ledger sequence to reconstruct. Defaults to the last indexed ledger.
    #[serde(default)]
    pub at_ledger: Option<u32>,
}

/// Where a historical holder snapshot came from, exposed to callers so they
/// can tell an exact snapshot from an event replay or archived Parquet file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotSource {
    RocksDb,
    Parquet,
    Events,
}

impl SnapshotSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::RocksDb => "rocksdb",
            Self::Parquet => "parquet",
            Self::Events => "events",
        }
    }
}

/// Resolve holders at `ledger` from the hot RocksDB index, falling back to
/// archived Parquet files beyond the retention horizon, then to in-memory
/// event replay. Never fails: an unavailable cold tier degrades gracefully.
pub fn holders_snapshot(
    state: &AppState,
    token_contract: &str,
    total_supply: &str,
    events: &[Event],
    ledger: u32,
) -> (Vec<Holder>, SnapshotSource) {
    if let Some(store) = &state.ledger_store {
        if let Ok(Some(holders)) = store.get_holder_snapshot(token_contract, ledger) {
            return (holders, SnapshotSource::RocksDb);
        }
        if let Ok(Some((found, holders))) = store.latest_holder_snapshot(token_contract) {
            if found <= ledger {
                return (holders, SnapshotSource::RocksDb);
            }
        }
    }
    let directory = std::env::var("RWA_ARCHIVE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./data/archive"));
    if let Some((_, holders)) =
        archive::latest_archived_snapshot(&directory, token_contract, ledger)
    {
        return (holders, SnapshotSource::Parquet);
    }
    (
        holders_at(events, token_contract, total_supply, ledger),
        SnapshotSource::Events,
    )
}

/// `GET /v1/assets/:id/holders?at_ledger=N` — historical holder balances with
/// storage-tier provenance.
pub async fn holders_at_ledger(
    State(state): State<AppState>,
    Path(id): Path<u64>,
    Query(query): Query<TimeTravelQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let snap = state.snapshot();
    let asset = snap
        .asset(id)
        .ok_or_else(|| ApiError::NotFound(format!("no asset with id {id}")))?;
    let ledger = query
        .at_ledger
        .unwrap_or_else(|| state.last_indexed_ledger());
    let (holders, source) = holders_snapshot(
        &state,
        &asset.token_contract,
        &asset.total_supply,
        &snap.events,
        ledger,
    );
    Ok(Json(json!({
        "asset_id": id,
        "ledger": ledger,
        "source": source.as_str(),
        "holders": holders,
    })))
}

/// `GET /v1/assets/:id/state?at_ledger=N` — the reconstructed holder state and
/// its canonical commitment for the requested ledger.
pub async fn state_at_ledger(
    State(state): State<AppState>,
    Path(id): Path<u64>,
    Query(query): Query<TimeTravelQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let snap = state.snapshot();
    let asset = snap
        .asset(id)
        .ok_or_else(|| ApiError::NotFound(format!("no asset with id {id}")))?;
    let ledger = query
        .at_ledger
        .unwrap_or_else(|| state.last_indexed_ledger());
    let (holders, source) = holders_snapshot(
        &state,
        &asset.token_contract,
        &asset.total_supply,
        &snap.events,
        ledger,
    );
    let mut entries: StateEntries = BTreeMap::new();
    for holder in &holders {
        entries.insert(
            holder.address.as_bytes().to_vec(),
            holder.balance.as_bytes().to_vec(),
        );
    }
    let commitment = CanonicalSha256Hasher.hash_state(&entries);
    Ok(Json(json!({
        "asset_id": id,
        "ledger": ledger,
        "source": source.as_str(),
        "token_contract": asset.token_contract,
        "total_supply": asset.total_supply,
        "holders": holders,
        "state_hash": hex::encode(commitment),
    })))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::holders_at;
    use crate::models::Event;

    fn transfer(id: u64, ledger: u32, from: Option<&str>, to: &str, amount: &str) -> Event {
        Event {
            id,
            contract: "TOKEN".to_string(),
            event_type: "transfer".to_string(),
            ledger,
            timestamp: None,
            data: json!({ "from": from, "to": to, "amount": amount }),
        }
    }

    fn events() -> Vec<Event> {
        vec![
            transfer(1, 10, None, "A", "100"),
            transfer(2, 20, Some("A"), "B", "40"),
            transfer(3, 30, Some("A"), "B", "60"),
        ]
    }

    #[test]
    fn replays_only_deltas_up_to_the_ledger() {
        let at_20 = holders_at(&events(), "TOKEN", "100", 20);
        assert_eq!(at_20.len(), 2);
        assert_eq!(at_20[0].address, "A");
        assert_eq!(at_20[0].balance, "60");
        assert_eq!(at_20[1].address, "B");
        assert_eq!(at_20[1].balance, "40");
        assert_eq!(at_20[0].share_percent, 60.0);
    }

    #[test]
    fn drops_zero_balances_and_ignores_other_contracts() {
        let at_30 = holders_at(&events(), "TOKEN", "100", 30);
        assert_eq!(at_30.len(), 1);
        assert_eq!(at_30[0].address, "B");
        assert!(holders_at(&events(), "OTHER", "100", 30).is_empty());
        assert!(holders_at(&events(), "TOKEN", "100", 5).is_empty());
    }
}

/// Events needed to rebuild holders at `at_ledger`: archived transfer partitions (when `ARCHIVE_DIR` is set) merged
/// with the in-memory snapshot, deduplicated by event id (issue #48).
pub fn events_through(
    snapshot: &[Event],
    token_contract: &str,
    at_ledger: u32,
) -> Result<Vec<Event>, crate::indexer::archive_store::ArchiveError> {
    use std::collections::HashSet;
    use crate::indexer::archive_store::ArchiveStore;

    let mut events = match ArchiveStore::from_env() {
        Some(store) => store.load_events(Some(token_contract), Some(at_ledger), Some("transfer"))?,
        None => Vec::new(),
    };
    let seen: HashSet<u64> = events.iter().map(|e| e.id).collect();
    events.extend(snapshot.iter().filter(|e| !seen.contains(&e.id)).cloned());
    Ok(events)
}
