-- Admin labels for anomaly alerts (issue #46). One label per admin per alert; a later label replaces the earlier one.
CREATE TABLE IF NOT EXISTS anomaly_feedback (
    alert_id       TEXT        NOT NULL,
    submitted_by   TEXT        NOT NULL,
    label          TEXT        NOT NULL CHECK (label IN ('true_positive', 'false_positive', 'benign_corporate_action')),
    submitted_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (alert_id, submitted_by)
);
