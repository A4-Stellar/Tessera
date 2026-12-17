-- Migration 0004: Distribute analytics and events tables with Citus (Issue #43 / #424).
--
-- Prerequisites:
--   - Citus extension is loaded on coordinator and all workers.
--   - Workers are already registered via citus_add_node().
--
-- This migration is SAFE TO RUN ONLINE: create_distributed_table()
-- acquires a brief ShareUpdateExclusiveLock (not AccessExclusive) on the
-- target table, so concurrent reads keep working and writes stall only
-- for the metadata update (~seconds).  Existing rows are redistributed
-- in the background by the Citus rebalancer.
--
-- Distribution column: asset_id  (the natural shard key — every point
-- query filters on it, and cross-asset aggregates are rare enough to
-- go through the coordinator).
--
-- Rollback: SELECT undistribute_table('<table>'); -- returns to local.

BEGIN;

-- 1. Ensure the Citus extension is available.
CREATE EXTENSION IF NOT EXISTS citus;

-- 2. Distribute the analytics table on asset_id.
--    shard_count defaults to citus.shard_count (typically 32).
--    Colocate analytics and events so joins between them stay shard-local.
SELECT create_distributed_table('analytics', 'asset_id',
       colocate_with := 'none');

-- 3. Distribute the events table, colocated with analytics.
SELECT create_distributed_table('events', 'asset_id',
       colocate_with := 'analytics');

-- 4. Distribute the compliance_snapshots table (frequently joined with
--    events on asset_id).
SELECT create_distributed_table('compliance_snapshots', 'asset_id',
       colocate_with := 'analytics');

-- 5. Create Citus-specific indexes on each distributed table.
--    These are executed on every shard automatically.
CREATE INDEX IF NOT EXISTS idx_analytics_asset_recorded
    ON analytics (asset_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_events_asset_ledger
    ON events (asset_id, ledger_sequence DESC);

CREATE INDEX IF NOT EXISTS idx_compliance_asset_updated
    ON compliance_snapshots (asset_id, updated_at DESC);

-- 6. Set up logical replication slots for active-active cross-region
--    sync (consumed by infrastructure/db/active_active_sync.rs and
--    cross_region_sync.rs).
SELECT pg_create_logical_replication_slot(
    'citus_active_slot_primary', 'pgoutput'
) WHERE NOT EXISTS (
    SELECT 1 FROM pg_replication_slots
    WHERE slot_name = 'citus_active_slot_primary'
);

-- 7. Create a publication covering the distributed tables so that
--    cross-region subscribers receive changes from all shards.
CREATE PUBLICATION tessera_citus_pub
    FOR TABLE analytics, events, compliance_snapshots
    WITH (publish = 'insert, update, delete');

-- 8. Record the migration version in the metadata table.
INSERT INTO _migration_log (version, description, applied_at)
VALUES (4, 'Citus horizontal sharding on asset_id', now())
ON CONFLICT (version) DO NOTHING;

COMMIT;
