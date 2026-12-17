//! Process-wide Postgres pool for the services that persist state (anomaly feedback, the erasure keyring).
//! Built from `RWA_DATABASE_URL` at startup. When the variable is unset, those services fall back to memory.

use std::sync::OnceLock;

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

static POOL: OnceLock<PgPool> = OnceLock::new();

/// Creates the pool from `RWA_DATABASE_URL` (lazily connected) and returns it. Returns `None` when unset.
pub fn init_from_env() -> Option<&'static PgPool> {
    let url = std::env::var("RWA_DATABASE_URL").ok().filter(|s| !s.trim().is_empty())?;
    let pool = PgPoolOptions::new().max_connections(5).connect_lazy(&url).ok()?;
    let _ = POOL.set(pool);
    POOL.get()
}

pub fn pool() -> Option<&'static PgPool> {
    POOL.get()
}
