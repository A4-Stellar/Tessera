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
