//! Periodic drift check for the anomaly detector (issue #46). Every six hours it recomputes PSI between the rolling
//! 7-day and 30-day windows, which updates the `tessera_anomaly_model_drift` gauge. A PSI above the threshold is
//! logged as a retraining request. This codebase has no retraining job, so the request only reaches the logs.

use std::time::Duration;

use tokio::sync::watch;

use crate::indexer::AppState;

pub const DRIFT_INTERVAL: Duration = Duration::from_secs(6 * 3600);

pub async fn run(state: AppState, mut shutdown: watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(DRIFT_INTERVAL);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let now = crate::graphql::subscriptions::now_secs();
                if let Some(report) = state.anomalies.evaluate_drift(now) {
                    tracing::info!(psi = report.psi, retrain = report.retrain, "anomaly model drift evaluated");
                }
            }
            _ = shutdown.changed() => break,
        }
    }
}
