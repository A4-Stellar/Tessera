//! Compliance contract — good-faith reconstruction of the deployed testnet
//! contract at `CBUERYDM7DXTZLLKDBRJKUBPFJ7M4OSUN4T7XKUARU345RLXNAIQD2IU`,
//! built from `docs/app/docs/contracts/compliance/page.mdx` and
//! cross-checked against the `RawKyc` shape `api/src/indexer/mod.rs`
//! already decodes from that live contract. See the repository root
//! `contracts/` entry in the pull request description for the full
//! reconstruction caveat.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short,
    xdr::ToXdr, Address, Bytes, BytesN, Env, IntoVal, String, Symbol, Val, Vec,
};

mod attestation;
pub mod concentration;
pub mod multisig_transfer;
pub mod offering;
mod oracle_verifier;
pub mod velocity;
pub mod wash_trade;
mod verifiable_credentials;
pub mod zk_aggregator;
#[cfg(test)]
mod zk_aggregator_test;
pub use attestation::{IdentityAttestation, RevocationProof};
pub use concentration::{ConcentrationLimit, ExposureSnapshot};
pub use multisig_transfer::{MultiSigTransferPolicy, PendingTransfer};
pub use offering::{OfferingRule, OfferingRuleType};
pub use oracle_verifier::{
    OracleAttestation, OracleConfig, OracleSignature, PriceData, Sep40Asset,
};
pub use verifiable_credentials::VerifiableCredential;
pub use wash_trade::{ExemptContractKind, SuspiciousFlowDetected, TransferHop, WashTradeConfig};
pub use zk_aggregator::{AggregatedProof, AggregationVerifyingKey, ZkAccreditation};
use soroban_sdk::contractclient;

#[contracttype]
enum AggKey {
    Verifier,            // Address of the aggregate-verifier contract (set by admin)
    Slot(Address),       // user -> bit slot in the bitmap
    BitmapChunk(u32),    // chunk index -> 256 bits
}

#[contractclient(name = "AggregateVerifierClient")]
pub trait AggregateVerifier {
    /// True iff `proof` is a valid aggregate proof whose public-input digest equals `digest`.
    fn verify(env: Env, proof: Bytes, digest: BytesN<32>) -> bool;
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ComplianceStatus {
    Approved,
    Pending,
    Rejected,
    Suspended,
}

#[contracttype]
#[derive(Clone)]
pub struct KycRecord {
    pub address: Address,
    pub status: ComplianceStatus,
    pub jurisdiction: String,
    pub verified_at: u32,
    pub expires_at: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    RecordNotFound = 3,
    InvalidExpiry = 4,
    Unauthorized = 5,
    /// Appended for issue #11. Placed after the highest pre-existing error
    /// code (5) rather than renumbering anything; note this contract's
    /// documented numbering already skips `2`.
    Paused = 6,
    /// Appended for issue #9 (modular transfer gate hooks). Placed after the
    /// highest pre-existing error code (6) rather than renumbering anything.
    HookAlreadyRegistered = 7,
    HookNotRegistered = 8,
    InvalidAttestation = 9,
    IssuerNotRegistered = 10,
    OracleAlreadyConfigured = 11,
    InvalidOracleConfig = 12,
    OracleAlreadyRegistered = 13,
    OracleNotRegistered = 14,
    InvalidOracleStake = 15,
    InvalidOracleThreshold = 16,
    /// Referenced by `require_admin` before `initialize` has run; appended
    /// after the highest existing code rather than reusing the documented
    /// gap at `2`.
    NotInitialized = 17,
    /// Issue #317 (aggregated ZK KYC proofs), appended after 17.
    ZkVerifyingKeyNotSet = 18,
    ZkInvalidVerifyingKey = 19,
    ZkIssuerNotAuthorized = 20,
    ZkInvalidBatch = 21,
    ZkProofExpired = 22,
    ZkProofRejected = 23,
    VelocityWindowInvalid = 24,
    VelocityCapInvalid = 25,
    VelocityReentrant = 26,
    /// Issue #478 (board-approved transfers), appended after 26.
    MultisigPolicyInvalid = 27,
    MultisigPolicyNotSet = 28,
    /// The amount does not need board approval; use a normal transfer.
    BelowMultisigThreshold = 29,
    NotBoardSigner = 30,
    AlreadySigned = 31,
    /// Unknown id, or the pending transfer already expired from storage.
    PendingTransferNotFound = 32,
    PendingTransferExpired = 33,
    /// A party is no longer allowlisted, or the velocity cap was hit.
    MultisigTransferNotCompliant = 34,
    MultisigInvalidAmount = 35,
    /// The policy changed after the transfer was requested.
    MultisigPolicyChanged = 36,
    /// Issue #536 (cross-asset issuer concentration limits), appended after 36.
    ConcentrationLimitInvalid = 37,
    ConcentrationGroupLimitReached = 38,
    LinkedAccountLimitReached = 39,
    InvalidIdentityCredential = 40,
    /// Issue #537 (wash-trade and circular self-transfer detection), appended after 40.
    WashTradeConfigInvalid = 41,
    /// Issue #538 (Reg S / Reg D offering rules & US-person geofencing), appended after 41.
    OfferingRuleInvalid = 42,
}

#[derive(Clone)]
#[contracttype]
pub(crate) enum DataKey {
    Admin,
    Record(Address),
    AllowList,
    BlockedJurisdictions,
    /// Issue #9: contract addresses of registered pluggable transfer-gate
    /// hooks (e.g. per-jurisdiction rule modules), each expected to expose
    /// `check(env, address: Address) -> bool`.
    Hooks,
    TaxResidency(Address),
    IssuerKey(Address),
    RevocationRoot(Address),
    AttestationMode,
    Attestation(Address),
    OracleMode,
    OracleToken,
    OracleSlashRecipient,
    OracleThreshold,
    OracleMinStake,
    OracleSlashBps,
    OracleKey(Address),
    OracleStake(Address),
    OracleList,
    OracleVote(Address, Address),
    OracleNonce(Address, Address),
    OracleRecord(Address),
    /// Issue #317: Groth16 verification key of the aggregation circuit.
    ZkAggVk,
    /// Issue #317: current credential-tree root of an authorized ZK issuer.
    ZkIssuerRoot(Address),
    /// Issue #317: accreditation recorded by an aggregated proof.
    ZkAccreditation(Address),
}

#[contract]
pub struct ComplianceContract;

#[contractimpl]
impl ComplianceContract {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&DataKey::AllowList, &Vec::<Address>::new(&env));
        env.storage()
            .instance()
            .set(&DataKey::BlockedJurisdictions, &Vec::<String>::new(&env));
        env.storage()
            .instance()
            .set(&DataKey::Hooks, &Vec::<Address>::new(&env));
    }

    #[allow(deprecated)] // Preserve the existing event topic and payload ABI.
    pub fn add_to_allowlist(
        env: Env,
        admin: Address,
        address: Address,
        jurisdiction: String,
        expires_at: u32,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        let now = env.ledger().sequence();
        if expires_at != 0 && expires_at <= now {
            panic_with_error!(env, Error::InvalidExpiry);
        }

        let is_new = !env
            .storage()
            .persistent()
            .has(&DataKey::Record(address.clone()));
        let record = KycRecord {
            address: address.clone(),
            status: ComplianceStatus::Approved,
            jurisdiction: jurisdiction.clone(),
            verified_at: now,
            expires_at,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Record(address.clone()), &record);

        if is_new {
            let mut list: Vec<Address> = env.storage().instance().get(&DataKey::AllowList).unwrap();
            list.push_back(address.clone());
            env.storage().instance().set(&DataKey::AllowList, &list);
        }

        env.events().publish(
            (symbol_short!("approved"), address),
            (jurisdiction, expires_at),
        );
    }

    #[allow(deprecated)] // Preserve the existing event topic and payload ABI.
    pub fn suspend(env: Env, admin: Address, address: Address) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        let mut record = Self::record_or_panic(&env, &address);
        record.status = ComplianceStatus::Suspended;
        env.storage()
            .persistent()
            .set(&DataKey::Record(address.clone()), &record);

        env.events()
            .publish((symbol_short!("suspend"), address), ());
    }

    #[allow(deprecated)] // Preserve the existing event topic and payload ABI.
    pub fn remove(env: Env, admin: Address, address: Address) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        if !env
            .storage()
            .persistent()
            .has(&DataKey::Record(address.clone()))
        {
            panic_with_error!(env, Error::RecordNotFound);
        }
        env.storage()
            .persistent()
            .remove(&DataKey::Record(address.clone()));

        let mut list: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::AllowList)
            .unwrap_or(Vec::new(&env));
        if let Some(idx) = list.iter().position(|a| a == address) {
            list.remove(idx as u32);
            env.storage().instance().set(&DataKey::AllowList, &list);
        }

        env.events()
            .publish((symbol_short!("removed"), address), ());
    }

    pub fn is_allowed(env: Env, address: Address) -> bool {
        let base_allowed = if oracle_verifier::oracle_mode_enabled(&env) {
            oracle_verifier::verify(&env, &address)
        } else if attestation::issuer_mode_enabled(&env) {
            attestation::verify(&env, &address)
        } else {
            let record: Option<KycRecord> =
                env.storage().persistent().get(&DataKey::Record(address.clone()));
            match record {
                Some(r)
                    if r.status == ComplianceStatus::Approved
                        && (r.expires_at == 0 || env.ledger().sequence() < r.expires_at) =>
                {
                    !Self::is_jurisdiction_blocked(env.clone(), r.jurisdiction)
                }
                _ => false,
            }
        };
        if !base_allowed {
            return false;
        }
        concentration::check_all_limits_for_holder(&env, &address)
    }

    pub fn set_velocity_window(env: Env, admin: Address, window_ledgers: u32) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        velocity::set_window_ledgers(&env, window_ledgers);
        env.events().publish(
            (symbol_short!("velwin"),),
            (window_ledgers, env.ledger().sequence()),
        );
    }

    pub fn set_velocity_cap(env: Env, admin: Address, jurisdiction: String, cap: i128) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        velocity::set_jurisdiction_cap(&env, jurisdiction.clone(), cap);
        env.events()
            .publish((symbol_short!("velcap"), jurisdiction), cap);
    }

    pub fn set_default_velocity_cap(env: Env, admin: Address, cap: i128) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        velocity::set_default_cap(&env, cap);
        env.events().publish((symbol_short!("veldc"),), cap);
    }

    pub fn get_velocity_config(env: Env) -> (u32, i128) {
        (velocity::window_ledgers(&env), velocity::default_cap(&env))
    }

    pub fn get_velocity_state(
        env: Env,
        account: Address,
        jurisdiction: String,
    ) -> Option<velocity::VelocityAccumulator> {
        velocity::state(&env, &account, &jurisdiction)
    }

    pub fn check_velocity(env: Env, account: Address, amount: i128, jurisdiction: String) -> bool {
        Self::require_not_paused(&env);
        velocity::check_and_record(&env, &account, amount, &jurisdiction)
    }

    // ---- issue #536: cross-asset issuer concentration limits ----

    /// Configure or replace a cross-asset concentration cap for an issuer or
    /// asset-class group. Admin-authenticated.
    pub fn set_concentration_limit(env: Env, admin: Address, limit: ConcentrationLimit) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        let group_id = limit.issuer_group_id.clone();
        let max_bps = limit.max_bps;
        let max_usd = limit.max_usd_equivalent;
        concentration::set_limit(&env, limit);
        env.events()
            .publish((symbol_short!("conclim"), group_id), (max_bps, max_usd));
    }

    /// Remove a previously configured cross-asset concentration cap.
    pub fn remove_concentration_limit(env: Env, admin: Address, issuer_group_id: BytesN<32>) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        concentration::remove_limit(&env, &issuer_group_id);
        env.events()
            .publish((symbol_short!("concdel"),), issuer_group_id);
    }

    /// Retrieve the configured concentration limit for `issuer_group_id`.
    pub fn get_concentration_limit(
        env: Env,
        issuer_group_id: BytesN<32>,
    ) -> Option<ConcentrationLimit> {
        concentration::get_limit(&env, &issuer_group_id)
    }

    /// Admin-authenticated binding of `account` to a linked-identity group ID
    /// so split wallets belonging to the same investor are aggregated together.
    pub fn link_identity_account(
        env: Env,
        admin: Address,
        account: Address,
        identity_group_id: BytesN<32>,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        concentration::link_account(&env, &account, &identity_group_id);
        env.events()
            .publish((symbol_short!("idlink"), account), identity_group_id);
    }

    /// Self-service linking of `credential.subject` to the identity group
    /// derived from a valid W3C Verifiable Credential and `identity_salt`.
    pub fn link_identity_with_credential(
        env: Env,
        credential: VerifiableCredential,
        identity_salt: BytesN<32>,
    ) -> BytesN<32> {
        Self::require_not_paused(&env);
        let group_id =
            verifiable_credentials::verify_and_derive_group(&env, &credential, &identity_salt)
                .unwrap_or_else(|| panic_with_error!(env, Error::InvalidIdentityCredential));
        concentration::link_account(&env, &credential.subject, &group_id);
        env.events().publish(
            (symbol_short!("idlink"), credential.subject),
            group_id.clone(),
        );
        group_id
    }

    /// Unlink `account` from its linked-identity group. Admin-authenticated.
    pub fn unlink_identity_account(env: Env, admin: Address, account: Address) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        concentration::unlink_account(&env, &account);
    }

    /// Resolve the effective identity group ID for `account`.
    pub fn get_identity_group(env: Env, account: Address) -> BytesN<32> {
        concentration::identity_group_of(&env, &account)
    }

    /// Check whether `holder` (aggregated across all linked wallets) remains
    /// within the configured concentration limit for `issuer_group_id` after
    /// adding `additional_amount` of `target_token`.
    pub fn check_concentration(
        env: Env,
        holder: Address,
        issuer_group_id: BytesN<32>,
        target_token: Option<Address>,
        additional_amount: i128,
    ) -> bool {
        Self::require_not_paused(&env);
        concentration::check_group_exposure(
            &env,
            &holder,
            &issuer_group_id,
            target_token.as_ref(),
            additional_amount,
        )
    }

    /// Return the most recently cached exposure snapshot for
    /// `(holder, issuer_group_id)` from `TemporaryStorage`.
    pub fn get_exposure_snapshot(
        env: Env,
        holder: Address,
        issuer_group_id: BytesN<32>,
    ) -> Option<ExposureSnapshot> {
        concentration::get_exposure_snapshot(&env, &holder, &issuer_group_id)
    }

    /// Verify a W3C-style credential transiently; no credential or claim is stored.
    pub fn verify_verifiable_credential(env: Env, credential: VerifiableCredential) -> bool {
        verifiable_credentials::verify(&env, &credential)
    }

    pub fn set_issuer(
        env: Env,
        admin: Address,
        issuer: Address,
        public_key: BytesN<32>,
        revocation_root: BytesN<32>,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::IssuerKey(issuer.clone()), &public_key);
        env.storage()
            .instance()
            .set(&DataKey::RevocationRoot(issuer.clone()), &revocation_root);
        env.storage()
            .instance()
            .set(&DataKey::AttestationMode, &true);
    }

    pub fn update_revocation_root(env: Env, issuer: Address, revocation_root: BytesN<32>) {
        issuer.require_auth();
        if !env
            .storage()
            .instance()
            .has(&DataKey::IssuerKey(issuer.clone()))
        {
            panic_with_error!(env, Error::IssuerNotRegistered);
        }
        env.storage()
            .instance()
            .set(&DataKey::RevocationRoot(issuer), &revocation_root);
    }

    /// Publicly query a provider's active verification key and revocation
    /// root so attestation submitters can construct proofs for the live root.
    pub fn get_issuer(env: Env, issuer: Address) -> Option<(BytesN<32>, BytesN<32>)> {
        let public_key = env
            .storage()
            .instance()
            .get(&DataKey::IssuerKey(issuer.clone()));
        let root = env
            .storage()
            .instance()
            .get(&DataKey::RevocationRoot(issuer));
        match (public_key, root) {
            (Some(key), Some(root)) => Some((key, root)),
            _ => None,
        }
    }

    /// Validate a signed assertion and its proof before storing it. The
    /// persistent entry's TTL is extended on submission and during checks.
    pub fn submit_attestation(env: Env, attestation: IdentityAttestation, proof: RevocationProof) {
        let investor = attestation.investor.clone();
        if !attestation::verify_with_proof(&env, &attestation, &investor, &proof) {
            panic_with_error!(env, Error::InvalidAttestation);
        }
        let key = DataKey::Attestation(investor);
        env.storage().persistent().set(&key, &(attestation, proof));
        env.storage()
            .persistent()
            .extend_ttl(&key, 100_000, 120_000);
    }

    /// Configure the bonded oracle set. The admin supplies the token used for
    /// oracle bonds and the destination for slashed stake.
    pub fn configure_oracles(
        env: Env,
        admin: Address,
        staking_token: Address,
        slash_recipient: Address,
        threshold: u32,
        minimum_stake: i128,
        slash_bps: u32,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        oracle_verifier::configure(
            &env,
            staking_token,
            slash_recipient,
            threshold,
            minimum_stake,
            slash_bps,
        );
    }

    /// Register an oracle after it authorizes depositing its bond.
    pub fn register_oracle(env: Env, oracle: Address, public_key: BytesN<32>, stake_amount: i128) {
        Self::require_not_paused(&env);
        oracle_verifier::register(&env, oracle, public_key, stake_amount);
    }

    /// Add more bond to an oracle whose stake has fallen below the minimum.
    pub fn restake_oracle(env: Env, oracle: Address, stake_amount: i128) {
        Self::require_not_paused(&env);
        oracle_verifier::restake(&env, oracle, stake_amount);
    }

    /// Remove an oracle and return its remaining bond. Admin-authenticated.
    pub fn remove_oracle(env: Env, admin: Address, oracle: Address) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        oracle_verifier::remove(&env, oracle);
    }

    /// Change the M in the configured M-of-N oracle quorum.
    pub fn set_oracle_threshold(env: Env, admin: Address, threshold: u32) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        oracle_verifier::set_threshold(&env, threshold);
    }

    /// Submit individually signed KYC/AML votes. Returns true only when the
    /// M-of-N quorum is reached and the new record is committed.
    pub fn submit_oracle_attestation(
        env: Env,
        attestation: OracleAttestation,
        signatures: Vec<OracleSignature>,
    ) -> bool {
        Self::require_not_paused(&env);
        oracle_verifier::submit(&env, attestation, signatures)
    }

    /// Get the latest KYC/AML result accepted by the configured oracle quorum.
    pub fn get_oracle_record(env: Env, investor: Address) -> Option<KycRecord> {
        oracle_verifier::get_record(&env, &investor)
    }

    /// Public oracle configuration and registered provider count.
    pub fn get_oracle_config(env: Env) -> Option<OracleConfig> {
        oracle_verifier::get_config(&env)
    }

    pub fn get_record(env: Env, address: Address) -> Option<KycRecord> {
        let oracle_record = oracle_verifier::get_record(&env, &address);
        oracle_record.or_else(|| env.storage().persistent().get(&DataKey::Record(address)))
    }

    pub fn get_allowlist(env: Env) -> Vec<Address> {
        env.storage()
            .instance()
            .get(&DataKey::AllowList)
            .unwrap_or(Vec::new(&env))
    }

    // ---- issue #9: modular transfer gate hooks for regulatory jurisdictions ----
    //
    // Jurisdictions/rules (e.g. SEC Regulation D vs. Regulation S) can be
    // added or removed without redeploying this contract by registering a
    // hook contract's address. Each registered hook is expected to expose
    // `check(env: Env, address: Address) -> bool`, evaluated via
    // cross-contract invocation. `is_allowed` itself is left untouched for
    // backward compatibility with existing callers (notably
    // `asset-token::compliance_allows`); `is_allowed_with_hooks` is the new
    // entry point that layers hook evaluation on top of it.

    /// Register a rule-module hook contract. Admin-authenticated.
    #[allow(deprecated)] // Preserve the existing event topic and payload ABI.
    pub fn register_hook(env: Env, admin: Address, hook_contract: Address) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        let mut hooks: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::Hooks)
            .unwrap_or(Vec::new(&env));
        if hooks.iter().any(|h| h == hook_contract) {
            panic_with_error!(env, Error::HookAlreadyRegistered);
        }
        hooks.push_back(hook_contract.clone());
        env.storage().instance().set(&DataKey::Hooks, &hooks);

        env.events()
            .publish((symbol_short!("hookreg"),), hook_contract);
    }

    /// Unregister a previously-registered hook contract. Admin-authenticated.
    #[allow(deprecated)] // Preserve the existing event topic and payload ABI.
    pub fn unregister_hook(env: Env, admin: Address, hook_contract: Address) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        let mut hooks: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::Hooks)
            .unwrap_or(Vec::new(&env));
        let idx = hooks
            .iter()
            .position(|h| h == hook_contract)
            .unwrap_or_else(|| panic_with_error!(env, Error::HookNotRegistered));
        hooks.remove(idx as u32);
        env.storage().instance().set(&DataKey::Hooks, &hooks);

        env.events()
            .publish((symbol_short!("hookunreg"),), hook_contract);
    }

    /// Currently registered transfer-gate hook contracts.
    pub fn get_hooks(env: Env) -> Vec<Address> {
        env.storage()
            .instance()
            .get(&DataKey::Hooks)
            .unwrap_or(Vec::new(&env))
    }

    /// `is_allowed` plus every registered hook's `check(address)`. Returns
    /// `true` only if the built-in checks pass AND every hook returns
    /// `true`. Hooks are evaluated in registration order and evaluation
    /// short-circuits on the first failing hook (or the first failing
    /// built-in check), so a rejected address never pays for the
    /// cross-contract calls that follow it.
    pub fn is_allowed_with_hooks(env: Env, address: Address) -> bool {
        if !Self::is_allowed(env.clone(), address.clone()) {
            return false;
        }

        let hooks: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::Hooks)
            .unwrap_or(Vec::new(&env));
        for hook in hooks.iter() {
            if !Self::invoke_hook_check(&env, &hook, &address) {
                return false;
            }
        }
        true
    }

    #[allow(deprecated)] // Preserve the existing event topic and payload ABI.
    pub fn block_jurisdiction(env: Env, admin: Address, jurisdiction: String) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        let mut list: Vec<String> = env
            .storage()
            .instance()
            .get(&DataKey::BlockedJurisdictions)
            .unwrap_or(Vec::new(&env));
        if !list.iter().any(|j| j == jurisdiction) {
            list.push_back(jurisdiction.clone());
            env.storage()
                .instance()
                .set(&DataKey::BlockedJurisdictions, &list);
        }

        env.events()
            .publish((symbol_short!("blockjur"),), jurisdiction);
    }

    #[allow(deprecated)] // Preserve the existing event topic and payload ABI.
    pub fn unblock_jurisdiction(env: Env, admin: Address, jurisdiction: String) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        let mut list: Vec<String> = env
            .storage()
            .instance()
            .get(&DataKey::BlockedJurisdictions)
            .unwrap_or(Vec::new(&env));
        if let Some(idx) = list.iter().position(|j| j == jurisdiction) {
            list.remove(idx as u32);
            env.storage()
                .instance()
                .set(&DataKey::BlockedJurisdictions, &list);
        }

        env.events()
            .publish((symbol_short!("unblkjur"),), jurisdiction);
    }

    pub fn is_jurisdiction_blocked(env: Env, jurisdiction: String) -> bool {
        let list: Vec<String> = env
            .storage()
            .instance()
            .get(&DataKey::BlockedJurisdictions)
            .unwrap_or(Vec::new(&env));
        list.iter().any(|j| j == jurisdiction)
    }

    pub fn set_tax_residency(
        env: Env,
        admin: Address,
        investor: Address,
        residency_hash: BytesN<32>,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        env.storage()
            .persistent()
            .set(&DataKey::TaxResidency(investor), &residency_hash);
    }

    pub fn get_tax_residency(env: Env, investor: Address) -> Option<BytesN<32>> {
        env.storage()
            .persistent()
            .get(&DataKey::TaxResidency(investor))
    }

    /// Current contract ABI version, polled by the off-chain indexer.
    // ---- Issue #317: aggregated ZK KYC proofs (see `zk_aggregator`) ----

    /// Install the aggregation circuit's Groth16 verification key.
    pub fn set_aggregation_vk(env: Env, admin: Address, vk: AggregationVerifyingKey) {
        Self::require_admin(&env, &admin);
        zk_aggregator::set_vk(&env, &vk);
    }

    /// Authorize `issuer` for aggregated proofs with its credential-tree root
    /// (a BLS12-381 scalar, big-endian), or replace that root.
    pub fn set_zk_issuer_root(env: Env, admin: Address, issuer: Address, root: BytesN<32>) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::ZkIssuerRoot(issuer), &root);
    }

    /// An authorized issuer rotates its own root, e.g. after revoking
    /// credentials; proofs against the old root stop verifying.
    pub fn update_zk_issuer_root(env: Env, issuer: Address, root: BytesN<32>) {
        issuer.require_auth();
        if zk_aggregator::issuer_root(&env, &issuer).is_none() {
            panic_with_error!(env, Error::ZkIssuerNotAuthorized);
        }
        env.storage()
            .instance()
            .set(&DataKey::ZkIssuerRoot(issuer), &root);
    }

    pub fn revoke_zk_issuer(env: Env, admin: Address, issuer: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .remove(&DataKey::ZkIssuerRoot(issuer));
    }

    pub fn get_zk_issuer_root(env: Env, issuer: Address) -> Option<BytesN<32>> {
        zk_aggregator::issuer_root(&env, &issuer)
    }

    /// Check an aggregated proof without recording anything.
    pub fn verify_aggregated_kyc(
        env: Env,
        issuer: Address,
        subjects: Vec<Address>,
        valid_until: u32,
        proof: AggregatedProof,
    ) -> bool {
        zk_aggregator::verify(&env, &issuer, &subjects, valid_until, &proof)
    }

    /// Verify an aggregated proof and record a `ZkAccreditation` for every
    /// subject. Anyone may submit: the proof is the authority. Returns the
    /// number of subjects accredited.
    pub fn submit_aggregated_kyc(
        env: Env,
        issuer: Address,
        subjects: Vec<Address>,
        valid_until: u32,
        proof: AggregatedProof,
    ) -> u32 {
        Self::require_not_paused(&env);
        if !zk_aggregator::verify(&env, &issuer, &subjects, valid_until, &proof) {
            panic_with_error!(env, Error::ZkProofRejected);
        }
        zk_aggregator::record(&env, &issuer, &subjects, valid_until);
        env.events().publish(
            (Symbol::new(&env, "zk_kyc_batch"), issuer),
            (subjects.len(), valid_until),
        );
        subjects.len()
    }

    /// Accreditation recorded for `subject` by an aggregated proof, if it is
    /// still unexpired.
    pub fn zk_accreditation(env: Env, subject: Address) -> Option<ZkAccreditation> {
        zk_aggregator::accreditation(&env, &subject)
            .filter(|a| env.ledger().sequence() < a.valid_until)
    }

    // ---- issue #478: multi-signature board approval for large transfers ----

    /// Configure the board policy: transfers of `token` above
    /// `threshold_amount` need `required_signatures` distinct co-signers from
    /// `board`. `expiry_ledgers = 0` uses the 24 h default. Replacing the
    /// policy invalidates transfers that are still pending.
    pub fn set_multisig_policy(
        env: Env,
        admin: Address,
        token: Address,
        threshold_amount: i128,
        required_signatures: u32,
        board: Vec<Address>,
        expiry_ledgers: u32,
    ) -> MultiSigTransferPolicy {
        Self::require_admin(&env, &admin);
        let expiry = if expiry_ledgers == 0 {
            multisig_transfer::DEFAULT_EXPIRY_LEDGERS
        } else {
            expiry_ledgers
        };
        multisig_transfer::set_policy(
            &env,
            token,
            threshold_amount,
            required_signatures,
            board,
            expiry,
        )
    }

    pub fn get_multisig_policy(env: Env) -> Option<MultiSigTransferPolicy> {
        multisig_transfer::policy(&env)
    }

    /// Asked by the asset token before every ordinary transfer.
    pub fn requires_board_approval(env: Env, token: Address, amount: i128) -> bool {
        multisig_transfer::requires_board_approval(&env, &token, amount)
    }

    /// Request a transfer above the threshold. Signed by `from`. Returns the
    /// pending transfer id.
    pub fn request_transfer(env: Env, from: Address, to: Address, amount: i128) -> u64 {
        Self::require_not_paused(&env);
        multisig_transfer::request(&env, from, to, amount)
    }

    /// Approve a pending transfer as a board member. Returns `true` when this
    /// signature reached the threshold and the transfer was executed.
    pub fn co_sign(env: Env, signer: Address, transfer_id: u64) -> bool {
        Self::require_not_paused(&env);
        multisig_transfer::co_sign(&env, signer, transfer_id)
    }

    /// A pending transfer, or `None` once it executed or expired.
    pub fn get_pending_transfer(env: Env, transfer_id: u64) -> Option<PendingTransfer> {
        multisig_transfer::pending(&env, transfer_id)
    }


    // ---- issue #537: wash-trade and circular self-transfer detection ----

    /// Configure the wash-trade ring-buffer and cooldown window. Admin-authenticated.
    pub fn set_wash_trade_config(env: Env, admin: Address, config: WashTradeConfig) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        wash_trade::set_config(&env, config);
    }

    pub fn get_wash_trade_config(env: Env) -> WashTradeConfig {
        wash_trade::get_config(&env)
    }

    /// Whitelist an AMM, orderbook, or settlement contract so legitimate
    /// liquidity routing is exempt from circular transfer detection.
    pub fn set_exempt_contract(
        env: Env,
        admin: Address,
        contract: Address,
        kind: ExemptContractKind,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        wash_trade::set_exempt(&env, &contract, kind);
    }

    /// Remove a previously whitelisted contract from wash-trade exemptions.
    pub fn remove_exempt_contract(env: Env, admin: Address, contract: Address) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        wash_trade::remove_exempt(&env, &contract);
    }

    pub fn get_exempt_contract_kind(env: Env, contract: Address) -> Option<ExemptContractKind> {
        wash_trade::get_exempt_kind(&env, &contract)
    }

    /// Transfer-gate check for circular self-transfers and 2-hop / 3-hop wash
    /// trades within the configured cooldown window. Records the hop in
    /// `TemporaryStorage` when allowed and emits `SuspiciousFlowDetected` on
    /// detection.
    pub fn check_and_record_transfer(
        env: Env,
        from: Address,
        to: Address,
        amount: i128,
    ) -> bool {
        Self::require_not_paused(&env);
        wash_trade::check_and_record(&env, &from, &to, amount)
    }

    /// Inspect an account's bounded outbound transfer ring-buffer.
    pub fn get_transfer_ring(env: Env, account: Address) -> Vec<TransferHop> {
        wash_trade::get_ring_entries(&env, &account)
    }


    // ---- issue #538: Reg S / Reg D lockup & dynamic US-person geofencing ----

    /// Configure or replace the offering rule for a token tranche. Admin-authenticated.
    pub fn set_offering_rule(
        env: Env,
        admin: Address,
        tranche_id: BytesN<32>,
        rule: OfferingRule,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        offering::set_rule(&env, &tranche_id, rule);
    }

    /// Remove a tranche offering rule. Admin-authenticated.
    pub fn remove_offering_rule(env: Env, admin: Address, tranche_id: BytesN<32>) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        offering::remove_rule(&env, &tranche_id);
    }

    pub fn get_offering_rule(env: Env, tranche_id: BytesN<32>) -> Option<OfferingRule> {
        offering::get_rule(&env, &tranche_id)
    }

    /// Assign a custom ISO jurisdiction code to a bit position (`0..64`) for
    /// `OfferingRule` allow/block bitmaps. Admin-authenticated.
    pub fn set_jurisdiction_bit(env: Env, admin: Address, jurisdiction: String, bit: u32) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        offering::set_jurisdiction_bit(&env, jurisdiction, bit);
    }

    /// Configure the external `ZkAccreditationContract` (`zk_accreditation.rs`)
    /// used to verify privacy-preserving accreditation commitments.
    pub fn set_zk_accreditation_contract(env: Env, admin: Address, verifier: Address) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        offering::set_zk_accreditation_contract(&env, verifier);
    }

    /// Bind an investor address to their privacy-preserving ZK accreditation
    /// identity commitment (no raw net-worth metadata stored on-chain).
    pub fn bind_accreditation_commitment(
        env: Env,
        admin: Address,
        investor: Address,
        identity_commitment: Bytes,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        offering::bind_accreditation_commitment(&env, &investor, identity_commitment);
    }

    /// Returns `true` if `investor` holds a valid accreditation attestation via
    /// either `zk_aggregator` or `zk_accreditation`.
    pub fn is_investor_accredited(env: Env, investor: Address) -> bool {
        offering::is_accredited(&env, &investor)
    }

    /// Enforce per-tranche Reg S / Reg D lockup, jurisdiction bitmap, US-person
    /// geofencing, and bilateral accreditation rules for `from -> to`.
    pub fn check_offering_transfer(
        env: Env,
        tranche_id: BytesN<32>,
        from: Address,
        to: Address,
    ) -> bool {
        offering::check_transfer(&env, &tranche_id, &from, &to)
    }

    pub fn version(_env: Env) -> u64 {
        1
    }

    // ---- issue #11: emergency pause + upgradeable contract pattern ----

    pub fn pause(env: Env, admin: Address) {
        Self::require_admin(&env, &admin);
        tessera_common::set_paused(&env, true);
    }

    pub fn unpause(env: Env, admin: Address) {
        Self::require_admin(&env, &admin);
        tessera_common::set_paused(&env, false);
    }

    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        Self::require_admin(&env, &admin);
        tessera_common::upgrade(&env, new_wasm_hash);
    }

    // ---- internal ----

    fn require_admin(env: &Env, admin: &Address) {
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized));
        admin.require_auth();
        if admin != &stored_admin {
            panic_with_error!(env, Error::Unauthorized);
        }
    }

    fn require_not_paused(env: &Env) {
        if tessera_common::is_paused(env) {
            panic_with_error!(env, Error::Paused);
        }
    }

    fn record_or_panic(env: &Env, address: &Address) -> KycRecord {
        env.storage()
            .persistent()
            .get(&DataKey::Record(address.clone()))
            .unwrap_or_else(|| panic_with_error!(env, Error::RecordNotFound))
    }

    /// Cross-contract call into a registered hook's `check(address)`.
    fn invoke_hook_check(env: &Env, hook: &Address, address: &Address) -> bool {
        let args: Vec<Val> = (address.clone(),).into_val(env);
        env.invoke_contract(hook, &Symbol::new(env, "check"), args)
    }

    // ---- Issue #245: Bulletproofs Zero-Knowledge Balance Range Proof Verification ----

    /// Verifies that `holder` owns a balance exceeding `threshold` without revealing the actual balance.
    pub fn verify_holder_balance_range(
        env: Env,
        holder: Address,
        threshold: u64,
        commitment: BytesN<32>,
        proof: zk_range_proof::ZkRangeProof,
    ) -> bool {
        let mut context = Bytes::new(&env);
        context.append(&holder.clone().to_xdr(&env));
        let valid = zk_range_proof::verify_balance_threshold_proof(
            &env,
            &commitment,
            threshold,
            &proof,
            &context,
        )
        .unwrap_or_default();

        if valid {
            let key = (symbol_short!("zk_range"), holder.clone());
            let expires_at = env.ledger().sequence() + 17280; // ~24h validity window
            let record = zk_range_proof::BalanceThresholdRecord {
                holder: holder.clone(),
                min_threshold: threshold,
                verified_at: env.ledger().sequence(),
                expires_at,
            };
            env.storage().persistent().set(&key, &record);
        }

        valid
    }

    /// Checks if `holder` has an active, unexpired balance verification at or above `min_threshold`.
    pub fn is_balance_threshold_verified(env: Env, holder: Address, min_threshold: u64) -> bool {
        let key = (symbol_short!("zk_range"), holder);
        if let Some(record) = env
            .storage()
            .persistent()
            .get::<_, zk_range_proof::BalanceThresholdRecord>(&key)
        {
            env.ledger().sequence() <= record.expires_at && record.min_threshold >= min_threshold
        } else {
            false
        }
    }
}

fn bit_is_set(env: &Env, slot: u32) -> bool {
    let chunk: BytesN<32> = env.storage().persistent()
        .get(&AggKey::BitmapChunk(slot / 256))
        .unwrap_or(BytesN::from_array(env, &[0u8; 32]));
    let idx = slot % 256;
    (chunk.to_array()[(idx / 8) as usize] >> (idx % 8)) & 1 == 1
}

fn set_bit(env: &Env, slot: u32, value: bool) {
    let key = AggKey::BitmapChunk(slot / 256);
    let mut arr = env.storage().persistent().get::<_, BytesN<32>>(&key)
        .unwrap_or(BytesN::from_array(env, &[0u8; 32])).to_array();
    let idx = slot % 256;
    if value { arr[(idx / 8) as usize] |= 1 << (idx % 8); }
    else     { arr[(idx / 8) as usize] &= !(1 << (idx % 8)); }
    env.storage().persistent().set(&key, &BytesN::from_array(env, &arr));
}

fn batch_digest(env: &Env, root: &BytesN<32>, slots: &Vec<u32>) -> BytesN<32> {
    let mut pre = Bytes::new(env);
    pre.append(&Bytes::from_array(env, &root.to_array()));
    for s in slots.iter() {
        pre.append(&Bytes::from_array(env, &s.to_be_bytes()));
    }
    env.crypto().sha256(&pre).into() // on some soroban-sdk versions: .to_bytes()
}
pub mod zk_balance_verifier;
pub mod zk_range_proof;
pub mod zk_verifier;

#[cfg(test)]
mod concentration_test;
#[cfg(test)]
mod multisig_transfer_test;
#[cfg(test)]
mod offering_test;
#[cfg(test)]
mod wash_trade_test;
#[cfg(test)]
mod mutation_test;
