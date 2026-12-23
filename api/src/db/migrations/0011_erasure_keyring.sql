-- Per-subject keys for GDPR cryptographic erasure (issue #47). Key material is stored wrapped under the KMS
-- key-encryption key, and erasure deletes the row. Only the erasure service may read or write this table.
CREATE TABLE IF NOT EXISTS erasure_keyring (
    subject_id     TEXT        PRIMARY KEY,
    wrapped_dek    BYTEA       NOT NULL,
    wrapped_blind  BYTEA       NOT NULL,
    kek_version    INTEGER     NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
