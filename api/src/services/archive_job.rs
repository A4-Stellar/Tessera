//! Scheduled archive writer (issue #48). Every hour it moves events older than the hot window into the archive
//! (see [`crate::indexer::archive_store`]). Disabled when `ARCHIVE_DIR` is unset.

use std::time::Duration;

use tokio::sync::watch;

use crate::indexer::archive_store::ArchiveStore;
use crate::indexer::AppState;
use crate::models::Event;

pub const ARCHIVE_INTERVAL: Duration = Duration::from_secs(3600);
/// Ledgers kept in memory behind the head (about two days). Older events are archived.
pub const HOT_RETENTION_LEDGERS: u32 = 172_800;

/// Archives every asset's events that are older than the hot window. Returns the number of objects written.
pub fn archive_cold_events(store: &ArchiveStore, events: &[Event]) -> usize {
    let Some(head) = events.iter().map(|e| e.ledger).max() else {
        return 0;
    };
    let cold_through = head.saturating_sub(HOT_RETENTION_LEDGERS);
    let cold: Vec<Event> = events.iter().filter(|e| e.ledger <= cold_through).cloned().collect();
    let mut contracts: Vec<&str> = cold.iter().map(|e| e.contract.as_str()).collect();
    contracts.sort_unstable();
    contracts.dedup();

    let mut written = 0;
    for contract in contracts {
        match store.archive_events(contract, &cold) {
            Ok(keys) => written += keys.len(),
            Err(e) => tracing::warn!(error = ?e, contract, "archive write failed"),
        }
    }
    written
}

pub async fn run(state: AppState, mut shutdown: watch::Receiver<bool>) {
    let Some(store) = ArchiveStore::from_env() else {
        tracing::info!("ARCHIVE_DIR is unset: archive writer disabled");
        return;
    };
    let mut ticker = tokio::time::interval(ARCHIVE_INTERVAL);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let snapshot = state.snapshot();
                let written = archive_cold_events(&store, &snapshot.events);
                if written > 0 {
                    tracing::info!(written, "archive partitions written");
                }
            }
            _ = shutdown.changed() => break,
        }
    }
}
