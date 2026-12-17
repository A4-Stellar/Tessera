//! Admin label feedback for anomaly alerts (issue #46).
//!
//! Operators label an alert as a true positive, a false positive, or a benign corporate action. Labels are stored
//! in `anomaly_feedback` and weighted when the detector is retrained: a confirmed positive keeps full weight, a
//! false positive is strongly down-weighted so the same pattern stops alerting, and a benign corporate action is
//! excluded from the baseline entirely.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertFeedback {
    TruePositive,
    FalsePositive,
    BenignCorporateAction,
}

impl AlertFeedback {
    /// Weight of an alert's observation in retraining. Zero removes it from the baseline.
    pub fn training_weight(self) -> f64 {
        match self {
            AlertFeedback::TruePositive => 1.0,
            AlertFeedback::FalsePositive => 0.1,
            AlertFeedback::BenignCorporateAction => 0.0,
        }
    }

    /// Parses the wire value used by `POST /v1/admin/security/anomalies/:id/feedback`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "true_positive" => Some(AlertFeedback::TruePositive),
            "false_positive" => Some(AlertFeedback::FalsePositive),
            "benign_corporate_action" => Some(AlertFeedback::BenignCorporateAction),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AlertFeedback::TruePositive => "true_positive",
            AlertFeedback::FalsePositive => "false_positive",
            AlertFeedback::BenignCorporateAction => "benign_corporate_action",
        }
    }
}

/// One stored label, as written to `anomaly_feedback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeedbackRecord {
    pub alert_id: String,
    pub label: AlertFeedback,
    pub submitted_by: String,
}

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

type FeedbackTable = Mutex<HashMap<(String, String), FeedbackRecord>>;

/// Process-wide label table, keyed by (alert id, admin). This is the in-process store used by the endpoint. The
/// durable store is the `anomaly_feedback` table in the migration, and replacing this table with it is the next
/// step, since the database handle is not yet part of the shared state.
fn table() -> &'static FeedbackTable {
    static TABLE: OnceLock<FeedbackTable> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Stores a label. A later label from the same admin on the same alert replaces the earlier one.
pub fn record_feedback(record: FeedbackRecord) {
    let key = (record.alert_id.clone(), record.submitted_by.clone());
    table().lock().unwrap_or_else(|e| e.into_inner()).insert(key, record);
}

/// Every label stored for an alert.
pub fn labels_for(alert_id: &str) -> Vec<FeedbackRecord> {
    table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|r| r.alert_id == alert_id)
        .cloned()
        .collect()
}

/// Training weight for an alert: the mean of its labels' weights, or 1.0 when no admin has labelled it.
pub fn alert_training_weight(alert_id: &str) -> f64 {
    let labels = labels_for(alert_id);
    if labels.is_empty() {
        return 1.0;
    }
    labels.iter().map(|r| r.label.training_weight()).sum::<f64>() / labels.len() as f64
}

/// Stores a label in Postgres (the `anomaly_feedback` table). A later label from the same admin replaces the
/// earlier one.
pub async fn store_feedback(pool: &sqlx::PgPool, record: &FeedbackRecord) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO anomaly_feedback (alert_id, submitted_by, label) VALUES ($1, $2, $3) \
         ON CONFLICT (alert_id, submitted_by) DO UPDATE SET label = EXCLUDED.label, submitted_at = now()",
    )
    .bind(&record.alert_id)
    .bind(&record.submitted_by)
    .bind(record.label.as_str())
    .execute(pool)
    .await
    .map(|_| ())
}

/// Labels stored in Postgres for one alert, mean training weight included.
pub async fn db_training_weight(pool: &sqlx::PgPool, alert_id: &str) -> Result<Option<f64>, sqlx::Error> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT label FROM anomaly_feedback WHERE alert_id = $1")
        .bind(alert_id)
        .fetch_all(pool)
        .await?;
    let weights: Vec<f64> = rows
        .iter()
        .filter_map(|(label,)| AlertFeedback::parse(label).map(AlertFeedback::training_weight))
        .collect();
    if weights.is_empty() {
        return Ok(None);
    }
    Ok(Some(weights.iter().sum::<f64>() / weights.len() as f64))
}
