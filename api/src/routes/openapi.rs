//! Canonical OpenAPI document for the active Axum routers.

use std::collections::BTreeSet;
use utoipa::OpenApi;

use crate::models::{
    AddressCompliance, AddressHolding, Asset, ComplianceSummary, Distribution, Event, Holder,
    Stats,
};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Stellar RWA Indexing API",
        version = "1.0.0",
        description = "REST API for indexed tokenized real-world asset activity on Stellar."
    ),
    servers(
        (url = "http://localhost:8080", description = "Local development"),
        (url = "https://api.example.com", description = "Configured production API")
    ),
    paths(
        super::index,
        super::version,
        super::health,
        super::metrics,
        crate::rsocket::handler,
        crate::ws::handler,
        crate::graphql::graphiql,
        crate::graphql::graphql_handler,
        super::stats::get,
        super::events::list,
        super::assets::list,
        super::assets::detail,
        super::assets::events,
        super::assets::analytics,
        super::assets::concentration_analytics,
        super::da::da_proof,
        super::holders::list,
        super::holders::by_address,
        super::holders::by_address_compliance,
        super::portfolio::get_portfolio,
        super::compliance::summary,
        super::compliance::for_address,
        super::pending_transfers::list,
        super::pending_transfers::sign,
        super::dividends::list,
        super::dividends::get_one,
        super::prospectus::get_prospectus,
        super::prospectus::get_prospectus_history,
        super::export::export,
        super::security::list,
        super::bridge::packets,
        super::bridge::observe,
        super::audit::verify,
        super::audit::list_entries,
        super::audit::get_entry,
        super::audit::mmr_root,
        super::audit::mmr_proof,
        super::audit::list_anchors,
        super::audit::publish_anchor,
        super::audit::create_entry,
        super::proofs::root,
        super::proofs::proof,
        super::proofs::verify,
        super::dlq::retry,
        super::cap_table_import::import_edgar,
        super::cap_table_import::sign_report,
        super::privacy::budget,
        super::privacy::erase,
        super::forensics::replay_forensics,
        super::slo::slo_report,
        super::shadow_health,
        super::meta::versions,
        super::sep24::stellar_toml,
        super::sep24::interactive_deposit,
        super::sep24::get_transaction,
        super::sep24::list_transactions,
        super::sep24::confirm_external,
        super::sep24::complete,
        super::sep24::submit_kyc,
        super::sep24::reverify,
        super::sep24::reverify_due,
        super::sep30::register_account,
        super::sep30::get_account,
        super::sep30::recover_account
    ),
    components(schemas(
        Stats,
        Event,
        Asset,
        Holder,
        AddressHolding,
        AddressCompliance,
        ComplianceSummary,
        Distribution,
        super::pending_transfers::PendingTransfersResponse,
        super::pending_transfers::SignRequest,
        super::pending_transfers::SignResponse,
        super::prospectus::ProspectusResponse,
        super::prospectus::ProspectusHistoryResponse,
        super::portfolio::HolderPortfolioResponse,
        super::forensics::ForensicsReplayQuery,
        super::forensics::StateDiscrepancy,
        super::forensics::ForensicsReport,
        super::privacy::EraseResponse,
        super::proofs::VerifyProofRequest,
        super::proofs::VerifyProofResponse,
        super::sep24::Transaction,
        super::sep24::DepositRequest,
        super::sep24::KycRequest,
        super::sep30::RegisterAccountRequest,
        super::sep30::RegisterAccountResponse,
        super::sep30::AccountDetailsResponse,
        super::sep30::RecoverAccountRequest,
        super::sep30::RecoverAccountResponse
    )),
    tags(
        (name = "Stats", description = "Platform-wide statistics"),
        (name = "Events", description = "Indexer contract events"),
        (name = "Assets", description = "Tokenized asset inventory"),
        (name = "Holders", description = "Asset holder and portfolio views")
    )
)]
pub struct ApiDoc;

/// Return the canonical in-process OpenAPI 3 document.
pub fn document() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

/// Serialize the canonical document as pretty-printed JSON.
pub fn dump_json() -> String {
    serde_json::to_string_pretty(&document()).expect("OpenAPI document serializes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_dump_matches_published_document() {
        let dumped: serde_json::Value =
            serde_json::from_str(&dump_json()).expect("dump is valid JSON");
        let published: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/public/openapi.json"))
                .expect("published OpenAPI is valid JSON");
        assert_eq!(dumped, published);
    }

    #[test]
    fn generated_document_covers_the_mounted_path_set() {
        let generated = ApiDoc::openapi();
        let generated_paths = generated.paths.paths.keys().cloned().collect::<BTreeSet<_>>();
        let mounted = [
            "/",
            "/version",
            "/health",
            "/metrics",
            "/.well-known/stellar.toml",
            "/sep24/transactions/deposit/interactive",
            "/sep24/transaction",
            "/sep24/transactions",
            "/sep24/transactions/{id}/confirm_external",
            "/sep24/transactions/{id}/complete",
            "/sep24/transactions/{id}/kyc",
            "/sep24/admin/reverify",
            "/sep24/admin/reverify/due",
            "/v1/stats",
            "/v1/events",
            "/v1/rsocket",
            "/v1/assets",
            "/v1/assets/{id}",
            "/v1/assets/{id}/da-proof",
            "/v1/assets/{id}/events",
            "/v1/assets/{id}/metrics/analytics",
            "/v1/assets/{id}/analytics",
            "/v1/assets/{id}/holders",
            "/v1/assets/{id}/compliance",
            "/v1/assets/{id}/pending-transfers",
            "/v1/assets/{id}/pending-transfers/{transfer_id}/sign",
            "/v1/assets/{id}/dividends",
            "/v1/assets/{id}/distributions/{did}",
            "/v1/assets/{id}/prospectus",
            "/v1/assets/{id}/prospectus/history",
            "/v1/assets/{id}/export",
            "/v1/holders/{address}",
            "/v1/holders/{address}/compliance",
            "/v1/holders/{address}/portfolio",
            "/v1/compliance/{address}",
            "/v1/security/anomalies",
            "/v1/bridge/packets",
            "/v1/audit/verify",
            "/v1/audit/entries",
            "/v1/audit/entries/{sequence}",
            "/v1/audit/mmr",
            "/v1/audit/{entry_id}/proof",
            "/v1/audit/anchors",
            "/v1/audit/anchor",
            "/v1/proofs/mmr",
            "/v1/proofs/mmr/{ledger_seq}",
            "/v1/assets/{id}/proofs/verify",
            "/v1/ws",
            "/v1/health",
            "/v1/metrics",
            "/v1/version",
            "/v1/sep24/transactions/deposit/interactive",
            "/v1/sep24/transaction",
            "/v1/sep24/transactions",
            "/v1/sep24/transactions/{id}/confirm_external",
            "/v1/sep24/transactions/{id}/complete",
            "/v1/sep24/transactions/{id}/kyc",
            "/v1/admin/dlq/retry",
            "/v1/admin/bridge/observations",
            "/v1/admin/cap-table/import-edgar",
            "/v1/admin/cap-table/reports/sign",
            "/v1/admin/privacy/budget",
            "/v1/admin/privacy/erase/{subject_id}",
            "/v1/admin/forensics/replay",
            "/v1/admin/slo/report",
            "/v1/admin/health/shadow",
            "/v1/meta/versions",
            "/graphql",
            "/sep30/accounts/{address}",
            "/sep30/accounts/{address}/recover",
            "/sep30/accounts/{address}/sign",
            "/sep30/accounts/{address}/sign/{signing_address}",
            "/v1/sep30/accounts/{address}",
            "/v1/sep30/accounts/{address}/recover",
            "/v1/sep30/accounts/{address}/sign",
            "/v1/sep30/accounts/{address}/sign/{signing_address}",
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();

        let missing = mounted
            .difference(&generated_paths)
            .cloned()
            .collect::<Vec<_>>();
        assert!(missing.is_empty(), "generated OpenAPI is missing mounted paths: {missing:?}");
    }
}
