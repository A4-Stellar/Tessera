BEGIN;

CREATE TABLE IF NOT EXISTS replication_conflict_audit (
    conflict_id       BIGSERIAL PRIMARY KEY,
    table_name        TEXT        NOT NULL,
    primary_key       TEXT        NOT NULL,
    local_region      TEXT        NOT NULL,
    remote_region     TEXT        NOT NULL,
    local_hlc         JSONB       NOT NULL,
    remote_hlc        JSONB       NOT NULL,
    winner_origin     TEXT        NOT NULL,
    resolution_method TEXT        NOT NULL,
    resolution        JSONB       NOT NULL,
    recorded_at       TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS idx_replication_conflict_audit_record
    ON replication_conflict_audit (table_name, primary_key, recorded_at DESC);

CREATE OR REPLACE FUNCTION record_replication_conflict(
    p_table_name TEXT,
    p_primary_key TEXT,
    p_local_region TEXT,
    p_remote_region TEXT,
    p_local_hlc JSONB,
    p_remote_hlc JSONB,
    p_winner_origin TEXT,
    p_resolution_method TEXT,
    p_resolution JSONB
) RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    inserted_id BIGINT;
BEGIN
    INSERT INTO replication_conflict_audit (
        table_name, primary_key, local_region, remote_region, local_hlc,
        remote_hlc, winner_origin, resolution_method, resolution
    ) VALUES (
        p_table_name, p_primary_key, p_local_region, p_remote_region, p_local_hlc,
        p_remote_hlc, p_winner_origin, p_resolution_method, p_resolution
    ) RETURNING conflict_id INTO inserted_id;
    RETURN inserted_id;
END;
$$;

-- The metrics sampler calls this with per-asset and cluster write IOPS.
-- isolate_tenant_to_new_shard moves the asset_id tenant and its colocated tables.
CREATE OR REPLACE FUNCTION isolate_hot_asset_if_needed(
    p_asset_id TEXT,
    p_asset_write_iops BIGINT,
    p_cluster_write_iops BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
BEGIN
    IF p_asset_id IS NULL OR p_asset_id = '' OR p_cluster_write_iops <= 0 THEN
        RETURN FALSE;
    END IF;
    IF p_asset_write_iops::NUMERIC / p_cluster_write_iops::NUMERIC <= 0.20 THEN
        RETURN FALSE;
    END IF;

    PERFORM isolate_tenant_to_new_shard(
        'analytics', p_asset_id, shard_transfer_mode := 'block_writes'
    );
    RETURN TRUE;
END;
$$;

COMMIT;