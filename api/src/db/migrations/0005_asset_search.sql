-- Hybrid asset search: weighted PostgreSQL FTS plus pgvector cosine similarity.
-- Requires the pgvector extension on the configured PostgreSQL cluster.
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS asset_search_documents (
    id                  BIGSERIAL PRIMARY KEY,
    asset_id            BIGINT NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    tenant_id           TEXT,
    title               TEXT NOT NULL,
    metadata            TEXT NOT NULL DEFAULT '',
    jurisdiction        TEXT,
    prospectus_summary  TEXT NOT NULL DEFAULT '',
    asset_type          TEXT NOT NULL,
    tvl                 NUMERIC(39, 0) NOT NULL DEFAULT 0,
    compliance_status   TEXT NOT NULL DEFAULT 'unknown',
    lifecycle_state     TEXT NOT NULL DEFAULT 'unknown',
    embedding           VECTOR(384),
    search_vector       TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('english', coalesce(title, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(metadata, '')), 'B') ||
        setweight(to_tsvector('english', coalesce(jurisdiction, '')), 'B') ||
        setweight(to_tsvector('english', coalesce(prospectus_summary, '')), 'C')
    ) STORED,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- NULL tenant IDs represent public documents; ordinary UNIQUE constraints do
-- not deduplicate NULL values, so use separate partial unique indexes.
CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_search_public_unique
    ON asset_search_documents (asset_id) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_search_tenant_unique
    ON asset_search_documents (asset_id, tenant_id) WHERE tenant_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_asset_search_vector
    ON asset_search_documents USING GIN (search_vector);
CREATE INDEX IF NOT EXISTS idx_asset_search_embedding
    ON asset_search_documents USING HNSW (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS idx_asset_search_tenant_asset
    ON asset_search_documents (tenant_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_asset_search_filters
    ON asset_search_documents (asset_type, jurisdiction, compliance_status, lifecycle_state, tvl);

-- Keep the public search corpus populated from the canonical indexed asset
-- table. Jurisdiction, prospectus summary, and embeddings are enriched by
-- tenant ingestion jobs when available; the core asset record is searchable
-- immediately without requiring a second indexer write path.
CREATE OR REPLACE FUNCTION sync_asset_search_document() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO asset_search_documents (
        asset_id, tenant_id, title, metadata, asset_type, tvl,
        compliance_status, lifecycle_state, updated_at
    ) VALUES (
        NEW.id, NULL, NEW.name,
        concat_ws(' ', NEW.symbol, NEW.issuer, NEW.description, NEW.token_contract),
        NEW.asset_type, GREATEST(NEW.valuation_cents, 0), 'unknown',
        CASE WHEN NEW.paused THEN 'paused' WHEN NEW.active THEN 'active' ELSE 'inactive' END,
        NOW()
    )
    ON CONFLICT (asset_id) WHERE tenant_id IS NULL DO UPDATE SET
        title = EXCLUDED.title,
        metadata = EXCLUDED.metadata,
        asset_type = EXCLUDED.asset_type,
        tvl = EXCLUDED.tvl,
        lifecycle_state = EXCLUDED.lifecycle_state,
        updated_at = NOW();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS assets_sync_search_document ON assets;
CREATE TRIGGER assets_sync_search_document
    AFTER INSERT OR UPDATE OF name, symbol, issuer, description, token_contract,
        asset_type, valuation_cents, active, paused
    ON assets FOR EACH ROW EXECUTE FUNCTION sync_asset_search_document();

INSERT INTO asset_search_documents (
    asset_id, tenant_id, title, metadata, asset_type, tvl,
    compliance_status, lifecycle_state
)
SELECT id, NULL, name,
       concat_ws(' ', symbol, issuer, description, token_contract),
       asset_type, GREATEST(valuation_cents, 0), 'unknown',
       CASE WHEN paused THEN 'paused' WHEN active THEN 'active' ELSE 'inactive' END
FROM assets
ON CONFLICT (asset_id) WHERE tenant_id IS NULL DO UPDATE SET
    title = EXCLUDED.title,
    metadata = EXCLUDED.metadata,
    asset_type = EXCLUDED.asset_type,
    tvl = EXCLUDED.tvl,
    lifecycle_state = EXCLUDED.lifecycle_state,
    updated_at = NOW();
