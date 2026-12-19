//! Stellar RWA API — a read-only REST index of tokenized real-world asset
//! activity on Stellar.
//!
//! The server starts the background indexer (which polls Soroban RPC every 10s)
//! and serves the current in-memory snapshot over HTTP. It holds no secrets,
//! signs nothing, and never mutates on-chain state. The `signer` module it also
//! ships is the HSM-backed signing path for the trusted jobs that *do* submit
//! transactions (dividends, rent, registry updates): the Stellar key stays
//! inside AWS KMS and only a signature ever leaves it.

mod analytics;
pub mod audit;
#[expect(
    dead_code,
    reason = "stampede lock-key helpers remain available for future Redis-lock coordination and are covered by unit tests"
)]
mod cache;
mod cluster;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "DbRouter::route/primary gain callers with the PostgreSQL persistence layer (#42)"
    )
)]
mod db;
mod healthcheck;
mod indexer;
mod middleware;
mod models;
mod routes;
pub mod rsocket;
mod rsocket_stream;
mod security;
mod services;
pub mod storage;
pub mod tracing;
mod ws;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use indexer::{AppState, Config, Indexer};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use tokio::sync::watch;

/// Latency buckets (seconds) for `rwa_http_request_duration_seconds`.
/// `0.1` must stay: it is the boundary of the p99 < 100 ms SLO (issue #312).
const HTTP_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[tokio::main]
async fn main() {
    // Container health probe (#26): the distroless image has no curl/shell.
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(healthcheck::run());
    }
    // Canonical, reproducible OpenAPI JSON for CI parity and documentation.
    if std::env::args().nth(1).as_deref() == Some("openapi") {
        print!("{}", routes::openapi::dump_json());
        return;
    }

    init_tracing();
    indexer::cloudflare_invalidator::start_stellar_toml_publisher();

    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "config validation failed; exiting");
            std::process::exit(1);
        }
    };
    // `tessera-api replay ...` (issue #104): admin backfill, then exit.
    if std::env::args().nth(1).as_deref() == Some("replay") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(indexer::replay::run_cli(&rest, &config).await);
    }
    tracing::info!(
        rpc = ?config.rpc_urls,
        registry = %config.registry_id,
        "starting stellar-rwa-api"
    );

    // Issue #312: export request latency as a real histogram (not the
    // default summary) so Prometheus can aggregate it across replicas and
    // the SLO rules in `infrastructure/monitoring/` can count requests under
    // the 100 ms latency objective via the `le="0.1"` bucket.
    let metrics_handle = PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full("rwa_http_request_duration_seconds".to_string()),
            HTTP_LATENCY_BUCKETS,
        )
        .expect("static latency buckets are non-empty")
        .install_recorder()
        .expect("failed to install Prometheus recorder");

    // Issue #7: `active_websocket_connections` gauge. The API currently only
    // serves plain HTTP (see the module doc above — it's a read-only REST
    // index), so this is wired up and registered at `0` rather than left
    // out entirely; it becomes live the moment a WebSocket handshake
    // handler is added, without a metric-name/dashboard-panel change.
    metrics::gauge!("active_websocket_connections").set(0.0);

    let mut state = AppState::new(config, metrics_handle);
    let audit_mmr_path = std::path::PathBuf::from(
        std::env::var("RWA_AUDIT_MMR_PATH").unwrap_or_else(|_| "./data/audit-mmr".into()),
    );
    if let Some(parent) = audit_mmr_path.parent() {
        if let Err(error) = std::fs::create_dir_all(parent) {
            tracing::error!(%error, path = %parent.display(), "failed to create audit MMR directory");
            std::process::exit(1);
        }
    }
    match audit::AuditLog::with_rocksdb(&audit_mmr_path) {
        Ok(audit_log) => state.audit = Arc::new(audit_log),
        Err(error) => {
            tracing::error!(%error, path = %audit_mmr_path.display(), "failed to restore audit MMR");
            std::process::exit(1);
        }
    }

    // Time-travel queries use a local RocksDB snapshot index when configured,
    // falling back to the archived Parquet tier beyond the retention horizon.
    if let Ok(path) = std::env::var("RWA_LEDGER_DB_PATH") {
        match storage::rocksdb::RocksLedger::open(&path) {
            Ok(store) => state.ledger_store = Some(Arc::new(store)),
            Err(error) => tracing::warn!(%error, %path, "time-travel RocksDB index disabled"),
        }
    }
    // Issues #475/#476: bridge and cap-table compliance alerts go to the
    // webhook service when an endpoint is configured.
    if let Ok(url) = std::env::var("RWA_ALERT_WEBHOOK_URL") {
        let (dispatcher, rx) = services::webhook::WebhookDispatcher::new(2);
        dispatcher.register(services::webhook::Subscription {
            id: "tessera-alerts".into(),
            endpoint_url: url,
            secret_key: std::env::var("RWA_ALERT_WEBHOOK_SECRET").unwrap_or_default(),
            asset_filter: None,
            event_filter: None,
        });
        state.bridge = Arc::new(
            services::bridge_monitor::BridgeMonitor::default()
                .with_sink(Box::new(dispatcher.clone())),
        );
        state.compliance_webhooks = Arc::new(dispatcher.clone());
        dispatcher.run(rx);
    }
    // Issue #476: EDGAR import and report signing.
    if let Ok(user_agent) = std::env::var("RWA_SEC_USER_AGENT") {
        state.edgar = Arc::new(services::edgar::SecEdgar::new(user_agent));
    }
    match services::edgar::ReportSigner::from_env() {
        Some(signer) => state.report_signer = Arc::new(signer),
        None => tracing::warn!(
            "RWA_REPORT_SIGNING_KEY not set; cap-table reports are signed with a per-process key"
        ),
    }

    // Issue #26: differential privacy for aggregate endpoints.
    match analytics::differential_privacy::PrivacyEngine::from_env() {
        Ok(engine) => state.privacy = Arc::new(engine),
        Err(e) => {
            tracing::error!(error = %e, "differential-privacy config validation failed; exiting");
            std::process::exit(1);
        }
    }

    // Shared shutdown flag: flipped once by `shutdown_signal` and observed
    // by the indexer's poll loop so it stops issuing new refresh cycles
    // once the process is terminating, rather than racing shutdown.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Issue #394: load the SPIFFE X.509 SVID for this workload. A missing
    // SVID is not fatal at startup — the rotation task keeps retrying — but a
    // revoked one terminates the process, including in-flight requests.
    match security::mtls::init_from_env() {
        Some(store) => {
            if let Err(error) = store.load_initial().await {
                tracing::warn!(%error, "no X.509 SVID available yet; rotation task will retry");
            }
            security::mtls::spawn_rotation(Arc::clone(&store), shutdown_rx.clone());
            security::mtls::spawn_revocation_enforcer(store, shutdown_rx.clone());
        }
        None => tracing::info!("SPIFFE SVID loading disabled; set SPIFFE_SVID_DIR to enable it"),
    }

    // Issue #159: only the elected leader polls Soroban RPC.
    state.node_role = cluster::leader_election::spawn(
        cluster::leader_election::ElectionConfig::from_env(),
        shutdown_rx.clone(),
    );

    // Issue #584: optional NATS JetStream regional edge replication mirror.
    if let Some(js_cfg) = cluster::jetstream_replication::JetStreamReplicationConfig::from_env() {
        tracing::info!(
            stream = %js_cfg.stream_name,
            "starting NATS JetStream regional edge replication mirror"
        );
        let _edge_snapshot = cluster::jetstream_replication::spawn_edge_mirror(
            js_cfg,
            None,
            shutdown_rx.clone(),
        );
    }

    // Issue #95: probe read replicas for availability and replication lag.
    match db::DbRouter::from_env() {
        Ok(Some(router)) => {
            let router = Arc::new(router);
            router.spawn_health_monitor(shutdown_rx.clone());
            state.search_db = Some(Arc::clone(&router));
            if let Err(error) = sqlx::raw_sql(include_str!("db/migrations/0005_asset_search.sql"))
                .execute(router.primary())
                .await
            {
                tracing::error!(%error, "asset search schema initialization failed");
                std::process::exit(1);
            }
            if let Err(error) = sqlx::raw_sql(include_str!(
                "db/migrations/0005_contract_event_schemas.sql"
            ))
            .execute(router.primary())
            .await
            {
                tracing::error!(%error, "contract event schema initialization failed");
                std::process::exit(1);
            }
            // Durable registry used by the orchestrator's Kafka Schema
            // Registry. The in-memory copy in AppState stays authoritative
            // for the hot decode path.
            state.persistent_schemas = Some(Arc::new(
                indexer::schema_registry::PostgresSchemaRegistry::from_pool(
                    router.primary().clone(),
                ),
            ));
            // Issue #163: quarantine table behind `POST /v1/admin/dlq/retry`.
            state.dlq = indexer::dlq::DeadLetterQueue::open(router.primary().clone()).await;
            if let Some(dlq) = state.dlq.clone() {
                let store = indexer::replay::FileEventStore::from_env();
                let retry_worker = dlq.clone();
                let worker_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    retry_worker.run_worker(store, worker_shutdown).await;
                });

                let mut publisher_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    loop {
                        if *publisher_shutdown.borrow() {
                            break;
                        }
                        match indexer::pulsar_producer::PulsarProducer::connect(
                            indexer::pulsar_producer::PulsarConfig::from_env(),
                        )
                        .await
                        {
                            Ok(pulsar) => {
                                dlq.set_pulsar(pulsar).await;
                                break;
                            }
                            Err(error) => {
                                tracing::error!(%error, "DLQ poison-pill publisher could not connect to Pulsar; retrying");
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                                    changed = publisher_shutdown.changed() => {
                                        if changed.is_err() || *publisher_shutdown.borrow() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(error = %e, "database config validation failed; exiting");
            std::process::exit(1);
        }
    }

    // Response-cache invalidation over Redis Pub/Sub. Every replica
    // subscribes; when the leader's indexer publishes `purge:<asset_id>` all
    // nodes drop the affected entries from their L1 cache within milliseconds.
    // A disconnect is retried so a transient Redis restart doesn't permanently
    // disable invalidation.
    if let Ok(cache_url) =
        std::env::var("RWA_CACHE_REDIS_URL").or_else(|_| std::env::var("RWA_RATE_LIMIT_REDIS_URL"))
    {
        match redis::Client::open(cache_url) {
            Ok(client) => {
                let response_cache = state.response_cache.clone();
                tokio::spawn(async move {
                    loop {
                        if let Err(error) = cache::pubsub_invalidator::run_invalidator(
                            client.clone(),
                            response_cache.clone(),
                        )
                        .await
                        {
                            tracing::warn!(%error, "cache invalidator disconnected; reconnecting");
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                });
            }
            Err(error) => tracing::warn!(%error, "cache invalidation disabled: invalid Redis URL"),
        }
    }
    // Issue #468: in sandbox mode expose a separate pool for RLS-scoped
    // reset/status endpoints. The role must not be BYPASSRLS/SUPERUSER, or the
    // tenant policies in 0005 would be silently bypassed.
    if std::env::var("RWA_SANDBOX_MODE")
        .ok()
        .is_some_and(|value| value == "true" || value == "1")
    {
        let url = std::env::var("RWA_SANDBOX_DATABASE_URL")
            .or_else(|_| std::env::var("RWA_DATABASE_URL"))
            .unwrap_or_default();
        match sqlx::postgres::PgPoolOptions::new().connect_lazy(&url) {
            Ok(pool) => {
                tracing::info!("sandbox mode enabled; RLS-scoped reset endpoints active");
                state.sandbox_db = Some(Arc::new(pool));
            }
            Err(error) => {
                tracing::error!(%error, "invalid sandbox database URL");
                std::process::exit(1);
            }
        }
    }

    // Persistent services (issues #46, #47): the Postgres pool, and the NATS bridge that feeds subscriptions (#45).
    services::db_handle::init_from_env();
    if let Ok(nats_url) = std::env::var("RWA_NATS_URL") {
        if !nats_url.trim().is_empty() {
            let bus = graphql::subscriptions::global_bus();
            tokio::spawn(async move {
                if let Err(error) = graphql::subscriptions::start_nats(&nats_url, bus).await {
                    tracing::error!(error = ?error, "NATS bridge stopped");
                }
            });
        }
    }

    // Spawn the indexer; it owns its own clone of the shared state.
    let indexer = Indexer::new(state.clone());
    let indexer_shutdown = shutdown_rx.clone();
    tokio::spawn(async move { indexer.run(indexer_shutdown).await });

    // Archive writer (issue #48): moves cold events to ARCHIVE_DIR hourly when configured.
    let archive_state = state.clone();
    let archive_shutdown = shutdown_rx.clone();
    tokio::spawn(services::archive_job::run(archive_state, archive_shutdown));

    // Anomaly model drift check (issue #46): PSI gauge every six hours.
    let drift_state = state.clone();
    let drift_shutdown = shutdown_rx.clone();
    tokio::spawn(services::drift_job::run(drift_state, drift_shutdown));

    // Shadow indexer: independent RPC node + independent snapshot, diffed
    // against the primary snapshot every 60 seconds. Divergences are dumped
    // into a separate RocksDB column family for forensics. A failure to open
    // the forensics store degrades to alerting without persistence; it never
    // prevents the shadow reader from starting.
    let forensics_path = std::path::PathBuf::from(std::env::var("RWA_SHADOW_FORENSICS_PATH")
        .unwrap_or_else(|_| "./data/shadow-forensics".into()));
    if let Some(parent) = forensics_path.parent() {
        if let Err(error) = std::fs::create_dir_all(parent) {
            tracing::warn!(%error, path = %parent.display(), "cannot create shadow forensics directory");
        }
    }
    match storage::rocksdb::RocksLedger::open(&forensics_path) {
        Ok(db) => state.shadow.set_forensics(Arc::new(db)),
        Err(error) => tracing::warn!(%error, "shadow forensics store unavailable; divergences will not be persisted"),
    }
    let shadow = Arc::clone(&state.shadow);
    let shadow_state = state.clone();
    let shadow_shutdown = shutdown_rx.clone();
    tokio::spawn(async move { shadow.run(shadow_state, shadow_shutdown).await });

    let app = routes::router(state).layer(tower_http::trace::TraceLayer::new_for_http());

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, %addr, "failed to bind");
            std::process::exit(1);
        }
    };
    tracing::info!(%addr, "listening");

    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(shutdown_tx))
    .await
    {
        tracing::error!(error = %e, "server error");
        std::process::exit(1);
    }
    tracing::info!("shut down cleanly");
}

/// Resolve when the process receives Ctrl-C (SIGINT) or SIGTERM, for
/// graceful shutdown. Axum stops accepting new connections and lets
/// in-flight requests finish once this future resolves; we also flip
/// `shutdown_tx` so the indexer's poll loop halts rather than starting
/// another refresh cycle mid-shutdown.
async fn shutdown_signal(shutdown_tx: watch::Sender<bool>) {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "failed to install Ctrl-C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => tracing::error!(error = %e, "failed to install SIGTERM handler"),
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received; finishing in-flight requests");
    let _ = shutdown_tx.send(true);
}

fn init_tracing() {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("tessera_api=info,tower_http=warn"));
    tracing_subscriber::registry()
        .with(filter)
        // Issue #103: every log record is PII-scrubbed before it is written.
        .with(fmt::layer().with_writer(middleware::pii_scrubber::ScrubbingMakeWriter))
        .init();
}
pub mod events;
pub mod graphql;
