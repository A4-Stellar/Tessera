#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREVIOUS_REF="${PREVIOUS_API_REF:-HEAD^}"
PORT="${TESSERA_PG_PORT:-55433}"
API_PORT="${TESSERA_API_PORT:-18080}"
CONTAINER="${TESSERA_N1_PG_CONTAINER:-tessera-n1-migration-test}"
TEMP_DIR="$(mktemp -d)"
API_PID=""

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker is required for N-1 compatibility tests" >&2
  exit 127
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: cargo is required to build the previous API revision" >&2
  exit 127
fi

cleanup() {
  if [ -n "$API_PID" ] && kill -0 "$API_PID" >/dev/null 2>&1; then
    kill "$API_PID" >/dev/null 2>&1 || true
  fi
  git -C "$ROOT" worktree remove --force "$TEMP_DIR" >/dev/null 2>&1 || true
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$TEMP_DIR"
}
trap cleanup EXIT

git -C "$ROOT" worktree add --detach "$TEMP_DIR" "$PREVIOUS_REF" >/dev/null
echo "Building N-1 API from $PREVIOUS_REF"
cargo build --locked --release --manifest-path "$TEMP_DIR/api/Cargo.toml"

docker run --detach --name "$CONTAINER" \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=tessera \
  -p "127.0.0.1:${PORT}:5432" \
  pgvector/pgvector:pg16 >/dev/null

for _ in $(seq 1 60); do
  docker exec "$CONTAINER" pg_isready -U postgres -d tessera >/dev/null 2>&1 && break
  sleep 1
done

for migration in $(find "$ROOT/api/src/db/migrations" -maxdepth 1 -type f -name "*.sql" | sort); do
  docker exec -i "$CONTAINER" psql -v ON_ERROR_STOP=1 -U postgres -d tessera <"$migration"
done

docker exec -i "$CONTAINER" psql -v ON_ERROR_STOP=1 -U postgres -d tessera <<'SQL'
INSERT INTO assets (
  token_contract, issuer, name, symbol, asset_type, description,
  compliance_contract
) VALUES (
  'CN1', 'GN1', 'N-1 Compatibility', 'N1', 'token', 'seed',
  'CN1COMP'
);
INSERT INTO holders (asset_id, address, balance) VALUES (1, 'GN1HOLDER', 25);
SQL

(
  cd "$TEMP_DIR/api"
  PORT="$API_PORT" \
  RWA_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:${PORT}/tessera" \
  ./target/release/tessera-api
) &
API_PID=$!

for _ in $(seq 1 45); do
  if curl --fail --silent "http://127.0.0.1:${API_PORT}/health" >/dev/null; then
    break
  fi
  sleep 1
done

curl --fail --silent "http://127.0.0.1:${API_PORT}/health" >/dev/null
curl --fail --silent "http://127.0.0.1:${API_PORT}/v1/assets/1" >/dev/null
echo "N-1 API compatibility check passed against the N schema."
