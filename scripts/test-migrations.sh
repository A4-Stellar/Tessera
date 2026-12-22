#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MIGRATIONS="$ROOT/api/src/db/migrations"
CONTAINER="${TESSERA_PG_CONTAINER:-tessera-migration-test}"
PORT="${TESSERA_PG_PORT:-55432}"
IMAGE="${TESSERA_PG_IMAGE:-pgvector/pgvector:pg16}"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker is required for migration integration tests" >&2
  exit 127
fi

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

start_postgres() {
  cleanup
  docker run --detach --name "$CONTAINER" \
    -e POSTGRES_USER=postgres \
    -e POSTGRES_PASSWORD=postgres \
    -e POSTGRES_DB=tessera \
    -p "127.0.0.1:${PORT}:5432" \
    "$IMAGE" >/dev/null

  for _ in $(seq 1 60); do
    if docker exec "$CONTAINER" pg_isready -U postgres -d postgres >/dev/null 2>&1 &&
       [ "$(docker exec "$CONTAINER" psql -U postgres -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='tessera'" 2>/dev/null)" = "1" ]; then
      sleep 1
      return 0
    fi
    sleep 1
  done
  echo "ERROR: PostgreSQL did not become ready" >&2
  docker logs "$CONTAINER" >&2 || true
  exit 1
}

apply_migrations() {
  for migration in $(find "$MIGRATIONS" -maxdepth 1 -type f -name "*.sql" | sort); do
    echo "Applying $(basename "$migration")"
    docker exec -i "$CONTAINER" psql -v ON_ERROR_STOP=1 -U postgres -d tessera <"$migration"
  done
}

start_postgres
apply_migrations

echo "Verifying fresh-database schema"
docker exec "$CONTAINER" psql -v ON_ERROR_STOP=1 -U postgres -d tessera <<'SQL'
SELECT to_regclass('public.assets');
SELECT to_regclass('public.events');
SELECT to_regclass('public.asset_search_documents');
SELECT to_regclass('public.contract_event_schema');
SELECT to_regclass('public.sandbox_assets');
SELECT to_regclass('public.erasure_keyring');
SELECT extname FROM pg_extension WHERE extname IN ('vector', 'timescaledb', 'citus') ORDER BY 1;
SQL

start_postgres
echo "Applying migrations before representative seed"
for migration in \
  "$MIGRATIONS/0001_initial.sql" \
  "$MIGRATIONS/0002_analytics_hypertable.sql" \
  "$MIGRATIONS/0003_failed_events.sql" \
  "$MIGRATIONS/0004_citus_distribution.sql" \
  "$MIGRATIONS/0005_asset_search.sql" \
  "$MIGRATIONS/0006_tenant_rate_limits.sql"; do
  docker exec -i "$CONTAINER" psql -v ON_ERROR_STOP=1 -U postgres -d tessera <"$migration"
done

docker exec -i "$CONTAINER" psql -v ON_ERROR_STOP=1 -U postgres -d tessera <<'SQL'
INSERT INTO assets (
  token_contract, issuer, name, symbol, asset_type, description,
  compliance_contract
) VALUES (
  'CSEED', 'GSEED', 'Seed Asset', 'SEED', 'token', 'rolling upgrade seed',
  'CSEEDCOMP'
);
INSERT INTO holders (asset_id, address, balance) VALUES (1, 'GSEEDHOLDER', 100);
SQL

echo "Applying remaining migrations to seeded database"
for migration in $(find "$MIGRATIONS" -maxdepth 1 -type f -name "*.sql" | sort | tail -n +7); do
  docker exec -i "$CONTAINER" psql -v ON_ERROR_STOP=1 -U postgres -d tessera <"$migration"
done

docker exec -i "$CONTAINER" psql -v ON_ERROR_STOP=1 -U postgres -d tessera <<'SQL'
SELECT COUNT(*) AS seeded_assets FROM assets;
SELECT COUNT(*) AS seeded_holders FROM holders;
SELECT COUNT(*) AS search_documents FROM asset_search_documents;
SQL

DOWN_COUNT="$(find "$MIGRATIONS" -maxdepth 1 -type f \( -name '*.down.sql' -o -name '*.down.sqlx' \) | wc -l)"
if [ "$DOWN_COUNT" -gt 0 ]; then
  echo "Down migrations present; validate them in an isolated disposable database: $DOWN_COUNT"
else
  echo "Rollback validation: no down migrations are shipped; migrations are forward-only/irreversible unless an explicit down file is added."
fi
