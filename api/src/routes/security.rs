//! `GET /v1/security/anomalies` - active risk flags for maintainer review
//! (issue #101). See [`crate::services::anomaly_detector`].

use axum::{
    extract::{Query, State},
    Json,
};
use serde::{Deserialize, Serialize};

use crate::indexer::AppState;
use crate::services::anomaly_detector::{RiskFlag, Z_THRESHOLD};

#[derive(Debug, Deserialize, Default)]
pub struct AnomalyQuery {
    /// Only flags for this account.
    pub account: Option<String>,
    /// Only flags whose peak Z-score is at least this.
    pub min_z: Option<f64>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AnomaliesResponse {
    pub threshold: f64,
    pub count: usize,
    pub flags: Vec<RiskFlag>,
}

#[utoipa::path(get, path="/v1/security/anomalies", tag="Security", responses((status=200, description="Active anomaly flags", body=AnomaliesResponse)))]
pub async fn list(
    State(state): State<AppState>,
    Query(q): Query<AnomalyQuery>,
) -> Json<AnomaliesResponse> {
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let flags: Vec<RiskFlag> = state
        .anomalies
        .active_flags(now)
        .into_iter()
        .filter(|f| q.account.as_deref().is_none_or(|a| a == f.account))
        .filter(|f| q.min_z.is_none_or(|z| f.peak_z_score >= z))
        .collect();
    Json(AnomaliesResponse {
        threshold: Z_THRESHOLD,
        count: flags.len(),
        flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::anomaly_detector::{Observation, ObservationKind};

    #[tokio::test]
    async fn lists_active_flags_and_filters() {
        let state = AppState::for_test_empty();
        let now = chrono::Utc::now().timestamp() as u64;
        let base = now - 30 * 60;
        for m in 0..20u64 {
            state.anomalies.observe(&Observation {
                account: "GA".into(),
                timestamp: base + m * 60,
                kind: ObservationKind::Transfer {
                    amount: 100.0 + (m % 3) as f64,
                },
            });
        }
        state.anomalies.observe(&Observation {
            account: "GA".into(),
            timestamp: base + 20 * 60,
            kind: ObservationKind::Transfer { amount: 1e7 },
        });
        let Json(all) = list(State(state.clone()), Query(AnomalyQuery::default())).await;
        assert!(all.count >= 1);
        assert_eq!(all.threshold, 3.5);
        let Json(none) = list(
            State(state.clone()),
            Query(AnomalyQuery {
                account: Some("GZ".into()),
                min_z: None,
            }),
        )
        .await;
        assert_eq!(none.count, 0);
        let Json(high) = list(
            State(state),
            Query(AnomalyQuery {
                account: None,
                min_z: Some(1e9),
            }),
        )
        .await;
        assert_eq!(high.count, 0);
    }
}

/// `POST /v1/admin/security/anomalies/:id/feedback` - an admin labels an alert (issue #46). Labels feed the
/// training weight of the alert (see `services::anomaly_feedback`).
#[derive(Debug, Deserialize)]
pub struct FeedbackBody {
    pub label: String,
    pub submitted_by: String,
}

pub async fn feedback(
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(body): Json<FeedbackBody>,
) -> Result<Json<crate::services::anomaly_feedback::FeedbackRecord>, (axum::http::StatusCode, String)> {
    use crate::services::anomaly_feedback::{record_feedback, AlertFeedback, FeedbackRecord};
    let label = AlertFeedback::parse(&body.label).ok_or_else(|| {
        (
            axum::http::StatusCode::BAD_REQUEST,
            "label must be one of true_positive, false_positive, benign_corporate_action".to_string(),
        )
    })?;
    if body.submitted_by.trim().is_empty() {
        return Err((axum::http::StatusCode::BAD_REQUEST, "submitted_by is required".to_string()));
    }
    let record = FeedbackRecord { alert_id: id, label, submitted_by: body.submitted_by };
    match crate::services::db_handle::pool() {
        Some(pool) => crate::services::anomaly_feedback::store_feedback(pool, &record)
            .await
            .map_err(|e| (axum::http::StatusCode::SERVICE_UNAVAILABLE, format!("feedback store failed: {e}")))?,
        None => record_feedback(record.clone()),
    }
    Ok(Json(record))
}
