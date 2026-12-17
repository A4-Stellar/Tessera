//! OpenAPI generation and mounted-router coverage.

use std::collections::BTreeSet;

fn mounted_paths() -> BTreeSet<&'static str> {
    [
        "/", "/version", "/health", "/metrics",
        "/.well-known/stellar.toml",
        "/sep24/transactions/deposit/interactive", "/sep24/transaction",
        "/sep24/transactions", "/sep24/transactions/{id}/confirm_external",
        "/sep24/transactions/{id}/complete", "/sep24/transactions/{id}/kyc",
        "/sep24/admin/reverify", "/sep24/admin/reverify/due",
        "/v1/stats", "/v1/events", "/v1/rsocket", "/v1/assets",
        "/v1/assets/{id}", "/v1/assets/{id}/da-proof",
        "/v1/assets/{id}/events", "/v1/assets/{id}/metrics/analytics",
        "/v1/assets/{id}/analytics", "/v1/assets/{id}/holders",
        "/v1/assets/{id}/compliance", "/v1/assets/{id}/pending-transfers",
        "/v1/assets/{id}/pending-transfers/{transfer_id}/sign",
        "/v1/assets/{id}/dividends", "/v1/assets/{id}/distributions/{did}",
        "/v1/assets/{id}/prospectus", "/v1/assets/{id}/prospectus/history",
        "/v1/assets/{id}/export", "/v1/holders/{address}",
        "/v1/holders/{address}/compliance", "/v1/holders/{address}/portfolio",
        "/v1/compliance/{address}", "/v1/security/anomalies",
        "/v1/bridge/packets", "/v1/audit/verify", "/v1/audit/entries",
        "/v1/audit/entries/{sequence}", "/v1/audit/mmr",
        "/v1/audit/{entry_id}/proof", "/v1/audit/anchors", "/v1/audit/anchor",
        "/v1/proofs/mmr", "/v1/proofs/mmr/{ledger_seq}",
        "/v1/assets/{id}/proofs/verify", "/v1/ws",
        "/v1/health", "/v1/metrics", "/v1/version",
        "/v1/sep24/transactions/deposit/interactive", "/v1/sep24/transaction",
        "/v1/sep24/transactions", "/v1/sep24/transactions/{id}/confirm_external",
        "/v1/sep24/transactions/{id}/complete", "/v1/sep24/transactions/{id}/kyc",
        "/v1/admin/dlq/retry", "/v1/admin/bridge/observations",
        "/v1/admin/cap-table/import-edgar", "/v1/admin/cap-table/reports/sign",
        "/v1/admin/privacy/budget", "/v1/admin/privacy/erase/{subject_id}", "/v1/admin/slo/report",
        "/v1/admin/forensics/replay",
        "/v1/admin/health/shadow", "/v1/meta/versions",
        "/graphql",
        "/sep30/accounts/{address}", "/sep30/accounts/{address}/recover",
        "/sep30/accounts/{address}/sign", "/sep30/accounts/{address}/sign/{signing_address}",
        "/v1/sep30/accounts/{address}", "/v1/sep30/accounts/{address}/recover",
        "/v1/sep30/accounts/{address}/sign", "/v1/sep30/accounts/{address}/sign/{signing_address}",
    ]
    .into_iter()
    .collect()
}

#[test]
fn published_openapi_covers_every_mounted_rest_path() {
    let published: serde_json::Value =
        serde_json::from_str(include_str!("../../docs/public/openapi.json"))
            .expect("published OpenAPI is valid JSON");
    let published_paths = published["paths"]
        .as_object()
        .expect("OpenAPI paths object")
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();

    let missing = mounted_paths()
        .into_iter()
        .filter(|path| !published_paths.contains(*path))
        .collect::<Vec<_>>();
    assert!(missing.is_empty(), "mounted paths missing from OpenAPI: {missing:?}");
}
