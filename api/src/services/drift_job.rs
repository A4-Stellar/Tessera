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
                    if report.retrain {
                        retrain_from_feedback().await;
                    }
                }
            }
            _ = shutdown.changed() => break,
        }
    }
}

/// The retraining input: how many alerts have admin labels and their mean training weight. The retrained model is
/// not produced here, since no trainer exists in this codebase. This is the summary that trainer would read.
async fn retrain_from_feedback() {
    let Some(pool) = crate::services::db_handle::pool() else {
        tracing::info!("retraining requested; no database configured, feedback not consulted");
        return;
    };
    let labelled: Result<(i64,), sqlx::Error> = sqlx::query_as("SELECT COUNT(DISTINCT alert_id) FROM anomaly_feedback")
        .fetch_one(pool)
        .await;
    match labelled {
        Ok((count,)) => tracing::info!(labelled_alerts = count, "retraining requested with feedback summary"),
        Err(error) => tracing::warn!(error = %error, "retraining requested; feedback summary unavailable"),
    }
}
