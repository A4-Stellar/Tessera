//! Dividend contract — good-faith reconstruction of the deployed testnet
//! contract at `CAR4XY3CEBQWFOL27JEWFW34KXSIZA7RFKDQMEIV7ZU723RWY37I2SYX`,
//! built from `docs/app/docs/contracts/dividend/page.mdx` and cross-checked
//! against the `RawDistribution` shape `api/src/indexer/mod.rs` already
//! decodes from that live contract. See the repository root `contracts/`
//! entry in the pull request description for the full reconstruction
//! caveat.
//!
//! Cross-contract calls to the asset-token and payment-token contracts use
//! `Env::invoke_contract` directly (rather than a generated client from
//! `contractimport!`) since this repository never shipped compiled `.wasm`
//! for the real, already-deployed contracts to import against.

#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, Address,
    BytesN, Env, IntoVal, Symbol, Val, Vec,
};

pub use merkle_claims::{
    merkle_node_hash, multi_leaf_hash, ClaimPayout, ClaimProof, EscheatmentReceipt,
    EstateClaimRecord, MultiCurrencyClaimProof, MultiCurrencyEpoch, RootMeta, RootSlot,
    TokenAllocation, TokenPool, TransferAgentMultisig,
};

#[contracttype]
#[derive(Clone)]
pub struct Distribution {
    pub id: u64,
    pub asset_token: Address,
    pub payment_token: Address,
    pub total_amount: i128,
    pub distributed: i128,
    pub created_at: u32,
    pub completed: bool,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    DistributionNotFound = 4,
    InvalidAmount = 5,
    NothingToClaim = 6,
    AlreadyClaimed = 7,
    /// Appended for issue #11. Placed after the highest pre-existing error
    /// code (7) rather than renumbering anything.
    Paused = 8,
    DripNotConfigured = 9,
    InvalidSwapOutput = 10,
    InvalidMerkleRoot = 11,
    InvalidMerkleProof = 12,
    InvalidClaimHolder = 13,
    /// Issue #541: multi-currency Merkle distributions, escheatment & estate claims.
    InvalidTaxBps = 14,
    InvalidPoolConfig = 15,
    EscheatmentNotReached = 16,
    AlreadyEscheated = 17,
    InvalidManifestHash = 18,
    TransferAgentNotConfigured = 19,
    InsufficientApprovals = 20,
    ComplianceDenied = 21,
    EstateProofMismatch = 22,
}

#[derive(Clone)]
#[contracttype]
enum DataKey {
    Admin,
    NextId,
    AllIds,
    Distribution(u64),
    Claimed(u64, Address),
    DripAmm,
    DripCapTable,
    RootMeta(RootSlot),
    DistributionRoot,
    ClaimedWord(u32, u32),
    Paid(u64, Address),
    MultiEpoch(u64),
    MultiClaimedWord(u64, u32),
    TransferAgentMultisig,
    EstateClaim(u64, u32),
}

#[contract]
pub struct DividendContract;

#[contractimpl]
impl DividendContract {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::NextId, &0u64);
        env.storage()
            .instance()
            .set(&DataKey::AllIds, &Vec::<u64>::new(&env));
    }

    pub fn create_distribution(
        env: Env,
        admin: Address,
        asset_token: Address,
        payment_token: Address,
        total_amount: i128,
    ) -> u64 {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        if total_amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }

        // Pull `total_amount` of `payment_token` from `admin` into this
        // contract's escrow. `admin.require_auth()` above covers the nested
        // `transfer` invocation via Soroban's auth propagation.
        Self::token_transfer(
            &env,
            &payment_token,
            &admin,
            &env.current_contract_address(),
            total_amount,
        );

        let id: u64 = env.storage().instance().get(&DataKey::NextId).unwrap();
        env.storage().instance().set(&DataKey::NextId, &(id + 1));

        let dist = Distribution {
            id,
            asset_token,
            payment_token,
            total_amount,
            distributed: 0,
            created_at: env.ledger().sequence(),
            completed: false,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Distribution(id), &dist);

        let mut all_ids: Vec<u64> = env.storage().instance().get(&DataKey::AllIds).unwrap();
        all_ids.push_back(id);
        env.storage().instance().set(&DataKey::AllIds, &all_ids);

        env.events()
            .publish((symbol_short!("created"), admin), (id, total_amount));
        id
    }

    pub fn claimable(env: Env, distribution_id: u64, holder: Address) -> i128 {
        let dist = match Self::get_distribution_opt(&env, distribution_id) {
            Some(d) => d,
            None => return 0,
        };
        if env
            .storage()
            .persistent()
            .has(&DataKey::Claimed(distribution_id, holder.clone()))
        {
            return 0;
        }

        let balance: i128 = Self::token_balance(&env, &dist.asset_token, &holder);
        if balance <= 0 {
            return 0;
        }
        let total_supply: i128 = Self::token_total_supply(&env, &dist.asset_token);
        if total_supply <= 0 {
            return 0;
        }

        // floor(total_amount * balance / total_supply)
        let share = dist.total_amount.saturating_mul(balance) / total_supply;

        // Bound by what remains in escrow. Balances are read live (matching
        // the deployed contract's documented behavior: a holder who
        // acquires more tokens before claiming gets a larger share on that
        // one claim). Without this bound, the SAME underlying tokens could
        // be moved through multiple not-yet-claimed, compliance-approved
        // addresses and each hop would compute a full share independently
        // — draining the escrow far beyond `total_amount` regardless of how
        // many distinct holders it was ever meant to cover. Capping every
        // payout to the remaining escrow keeps the single-holder,
        // live-balance semantics intact while making the aggregate payout
        // across all claimants bounded by what was actually escrowed.
        let remaining = dist.total_amount.saturating_sub(dist.distributed);
        share.min(remaining.max(0))
    }

    /// Legacy live-balance claim, retained so existing holders and fuzz
    /// targets keep working alongside the new Merkle path.
    pub fn claim_legacy(env: Env, distribution_id: u64, holder: Address) {
        Self::require_not_paused(&env);
        holder.require_auth();

        let mut dist: Distribution = env
            .storage()
            .persistent()
            .get(&DataKey::Distribution(distribution_id))
            .unwrap_or_else(|| panic_with_error!(env, Error::DistributionNotFound));

        let claimed_key = DataKey::Claimed(distribution_id, holder.clone());
        if env.storage().persistent().has(&claimed_key) {
            panic_with_error!(env, Error::AlreadyClaimed);
        }

        let amount = Self::claimable(env.clone(), distribution_id, holder.clone());
        if amount <= 0 {
            panic_with_error!(env, Error::NothingToClaim);
        }

        if drip::is_enabled(&env, &holder) {
            let amm: Address = env
                .storage()
                .instance()
                .get(&DataKey::DripAmm)
                .unwrap_or_else(|| panic_with_error!(env, Error::DripNotConfigured));
            let cap_table: Address = env
                .storage()
                .instance()
                .get(&DataKey::DripCapTable)
                .unwrap_or_else(|| panic_with_error!(env, Error::DripNotConfigured));
            drip::execute(
                &env,
                &amm,
                &cap_table,
                &dist.payment_token,
                &dist.asset_token,
                &holder,
                amount,
            );
        } else {
            Self::token_transfer(
                &env,
                &dist.payment_token,
                &env.current_contract_address(),
                &holder,
                amount,
            );
        }
        env.storage().persistent().set(&claimed_key, &true);
        Self::record_claim(&env, &mut dist, amount);

        env.events()
            .publish((symbol_short!("claim"), holder), (distribution_id, amount));
    }

    /// Pull-based Merkle claim. The proof authorizes the committed payee, so
    /// no `holder.require_auth()` is needed. `leaf_index` selects both the
    /// claim bitmap slot and the left/right sibling ordering.
    pub fn claim(env: Env, proof: ClaimProof, leaf_index: u32) -> i128 {
        Self::require_not_paused(&env);
        let mut dist: Distribution = env
            .storage()
            .persistent()
            .get(&DataKey::Distribution(proof.distribution_id))
            .unwrap_or_else(|| panic_with_error!(env, Error::DistributionNotFound));

        let contract_address = env.current_contract_address();
        let payment_token = dist.payment_token.clone();
        let amount = merkle_claims::claim(&env, &proof, leaf_index, |holder, due| {
            Self::token_transfer(&env, &payment_token, &contract_address, holder, due);
        });
        Self::record_claim(&env, &mut dist, amount);
        amount
    }

    /// Commit (or rotate) the Merkle root for a distribution. The prior root
    /// remains claimable until `valid_until`, so pending proofs are not
    /// invalidated by a rotation.
    pub fn set_root(
        env: Env,
        admin: Address,
        distribution_id: u64,
        root: BytesN<32>,
        leaf_count: u32,
        valid_until: u32,
        total_entitlement: i128,
    ) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        merkle_claims::commit_root(
            &env,
            distribution_id,
            root,
            leaf_count,
            valid_until,
            total_entitlement,
        );
    }

    pub fn rotate_root(
        env: Env,
        admin: Address,
        distribution_id: u64,
        root: BytesN<32>,
        leaf_count: u32,
        valid_until: u32,
        total_entitlement: i128,
    ) {
        Self::set_root(
            env,
            admin,
            distribution_id,
            root,
            leaf_count,
            valid_until,
            total_entitlement,
        );
    }

    pub fn get_root(env: Env) -> BytesN<32> {
        merkle_claims::current_root(&env)
            .map(|meta| meta.root)
            .unwrap_or_else(|| BytesN::from_array(&env, &[0u8; 32]))
    }

    pub fn get_root_meta(env: Env, slot: RootSlot) -> Option<RootMeta> {
        match slot {
            RootSlot::Current => merkle_claims::current_root(&env),
            RootSlot::Previous => merkle_claims::previous_root(&env),
        }
    }

    pub fn sync_root_cache(env: Env) {
        merkle_claims::sync_root_cache(&env);
    }

    pub fn get_root_cache(env: Env) -> BytesN<32> {
        env.storage()
            .temporary()
            .get(&DataKey::DistributionRoot)
            .unwrap_or_else(|| BytesN::from_array(&env, &[0u8; 32]))
    }

    pub fn merkle_claimed(env: Env, distribution_id: u64, holder: Address) -> bool {
        merkle_claims::claimed(&env, distribution_id, &holder)
    }

    pub fn merkle_paid(env: Env, distribution_id: u64, holder: Address) -> i128 {
        merkle_claims::paid(&env, distribution_id, &holder)
    }

    // ---- Issue #541: Multi-currency distributions, escheatment & estate claims ----

    /// Create and fund a multi-currency Merkle distribution epoch.
    /// Each `(token, amount)` pair in `token_allocations` is pulled from `admin`
    /// into contract escrow atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn create_multi_currency_distribution(
        env: Env,
        admin: Address,
        asset_token: Address,
        token_allocations: Vec<TokenAllocation>,
        root: BytesN<32>,
        leaf_count: u32,
        valid_until: u32,
        escheatment_deadline_ledger: u32,
        custodian_escrow: Address,
        tax_treasury: Address,
    ) -> u64 {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        if token_allocations.is_empty() {
            panic_with_error!(env, Error::InvalidPoolConfig);
        }

        let contract_address = env.current_contract_address();
        let mut pools = Vec::new(&env);
        let mut total_all: i128 = 0;
        let first_token = token_allocations.get(0).unwrap().token;

        for alloc in token_allocations.iter() {
            let token = alloc.token;
            let amount = alloc.total_amount;
            if amount <= 0 {
                panic_with_error!(env, Error::InvalidAmount);
            }
            Self::token_transfer(&env, &token, &admin, &contract_address, amount);
            total_all = total_all
                .checked_add(amount)
                .unwrap_or_else(|| panic_with_error!(env, Error::InvalidAmount));
            pools.push_back(TokenPool {
                token,
                total_amount: amount,
                claimed_net: 0,
                tax_withheld: 0,
                escheated: 0,
            });
        }

        let id: u64 = env.storage().instance().get(&DataKey::NextId).unwrap();
        env.storage().instance().set(&DataKey::NextId, &(id + 1));

        let dist = Distribution {
            id,
            asset_token,
            payment_token: first_token,
            total_amount: total_all,
            distributed: 0,
            created_at: env.ledger().sequence(),
            completed: false,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Distribution(id), &dist);

        let mut all_ids: Vec<u64> = env.storage().instance().get(&DataKey::AllIds).unwrap();
        all_ids.push_back(id);
        env.storage().instance().set(&DataKey::AllIds, &all_ids);

        merkle_claims::init_multi_currency_epoch(
            &env,
            id,
            root,
            leaf_count,
            valid_until,
            escheatment_deadline_ledger,
            custodian_escrow,
            tax_treasury,
            pools,
        );
        id
    }

    /// Claim a multi-currency Merkle leaf `(holder, payout_token, gross_amount, tax_bps)`.
    /// Pays `net_amount` to `proof.holder` and `tax_withheld` to `tax_treasury`.
    pub fn claim_multi_currency(
        env: Env,
        proof: MultiCurrencyClaimProof,
        leaf_index: u32,
    ) -> ClaimPayout {
        Self::require_not_paused(&env);
        let mut dist: Distribution = env
            .storage()
            .persistent()
            .get(&DataKey::Distribution(proof.distribution_id))
            .unwrap_or_else(|| panic_with_error!(env, Error::DistributionNotFound));

        let contract_address = env.current_contract_address();
        let recipient = proof.holder.clone();
        let payout = merkle_claims::claim_multi_currency_for_recipient(
            &env,
            &proof,
            leaf_index,
            &recipient,
            |token, to, amount| {
                Self::token_transfer(&env, token, &contract_address, to, amount);
            },
        );
        Self::record_claim(&env, &mut dist, payout.gross_amount);
        payout
    }

    /// Atomically sweep all unclaimed funds across every payout token in a
    /// multi-currency epoch to its designated `custodian_escrow` once
    /// `escheatment_deadline_ledger` has been reached, recording the on-chain
    /// `unclaimed_manifest_hash`.
    pub fn sweep_escheatment(
        env: Env,
        admin: Address,
        distribution_id: u64,
        unclaimed_manifest_hash: BytesN<32>,
    ) -> EscheatmentReceipt {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        let mut dist: Distribution = env
            .storage()
            .persistent()
            .get(&DataKey::Distribution(distribution_id))
            .unwrap_or_else(|| panic_with_error!(env, Error::DistributionNotFound));

        let contract_address = env.current_contract_address();
        let receipt = merkle_claims::sweep_escheatment(
            &env,
            distribution_id,
            unclaimed_manifest_hash,
            |token, custodian, amount| {
                Self::token_transfer(&env, token, &contract_address, custodian, amount);
            },
        );

        let mut swept_total: i128 = 0;
        for pool in receipt.swept_pools.iter() {
            swept_total = swept_total.saturating_add(pool.escheated);
        }
        Self::record_claim(&env, &mut dist, swept_total);
        receipt
    }

    /// Configure the compliance contract and transfer-agent multisig required
    /// to authorize `claim_for_estate`.
    pub fn configure_transfer_agent_multisig(
        env: Env,
        admin: Address,
        compliance_contract: Address,
        agents: Vec<Address>,
        threshold: u32,
    ) {
        Self::require_admin(&env, &admin);
        if threshold == 0 || threshold > agents.len() {
            panic_with_error!(env, Error::InsufficientApprovals);
        }
        for i in 0..agents.len() {
            let a = agents.get(i).unwrap();
            for j in (i + 1)..agents.len() {
                if agents.get(j).unwrap() == a {
                    panic_with_error!(env, Error::Unauthorized);
                }
            }
        }
        let cfg = TransferAgentMultisig {
            compliance_contract,
            agents,
            threshold,
        };
        env.storage()
            .instance()
            .set(&DataKey::TransferAgentMultisig, &cfg);
    }

    /// Claim a deceased holder's unclaimed multi-currency dividend leaf on behalf
    /// of a verified estate `claimant`, gated by the compliance transfer-agent
    /// multisig and on-chain compliance eligibility check.
    #[allow(clippy::too_many_arguments)]
    pub fn claim_for_estate(
        env: Env,
        deceased_holder: Address,
        claimant: Address,
        legal_proof_hash: BytesN<32>,
        merkle_proof: MultiCurrencyClaimProof,
        leaf_index: u32,
        approvers: Vec<Address>,
    ) -> ClaimPayout {
        Self::require_not_paused(&env);
        if legal_proof_hash == BytesN::from_array(&env, &[0u8; 32])
            || merkle_proof.holder != deceased_holder
        {
            panic_with_error!(env, Error::EstateProofMismatch);
        }

        let multisig: TransferAgentMultisig = env
            .storage()
            .instance()
            .get(&DataKey::TransferAgentMultisig)
            .unwrap_or_else(|| panic_with_error!(env, Error::TransferAgentNotConfigured));

        if approvers.len() < multisig.threshold {
            panic_with_error!(env, Error::InsufficientApprovals);
        }
        for i in 0..approvers.len() {
            let approver = approvers.get(i).unwrap();
            if !multisig.agents.contains(&approver) {
                panic_with_error!(env, Error::Unauthorized);
            }
            for j in (i + 1)..approvers.len() {
                if approvers.get(j).unwrap() == approver {
                    panic_with_error!(env, Error::InsufficientApprovals);
                }
            }
            approver.require_auth();
        }

        // Verify estate claimant passes compliance eligibility.
        let compliance_args: Vec<Val> = (claimant.clone(),).into_val(&env);
        let allowed: bool = env.invoke_contract(
            &multisig.compliance_contract,
            &Symbol::new(&env, "is_allowed"),
            compliance_args,
        );
        if !allowed {
            panic_with_error!(env, Error::ComplianceDenied);
        }

        let mut dist: Distribution = env
            .storage()
            .persistent()
            .get(&DataKey::Distribution(merkle_proof.distribution_id))
            .unwrap_or_else(|| panic_with_error!(env, Error::DistributionNotFound));

        let contract_address = env.current_contract_address();
        let payout = merkle_claims::claim_multi_currency_for_recipient(
            &env,
            &merkle_proof,
            leaf_index,
            &claimant,
            |token, to, amount| {
                Self::token_transfer(&env, token, &contract_address, to, amount);
            },
        );
        Self::record_claim(&env, &mut dist, payout.gross_amount);

        let record = EstateClaimRecord {
            distribution_id: merkle_proof.distribution_id,
            deceased_holder: deceased_holder.clone(),
            claimant: claimant.clone(),
            payout_token: merkle_proof.payout_token.clone(),
            legal_proof_hash: legal_proof_hash.clone(),
            net_amount: payout.net_amount,
            tax_withheld: payout.tax_withheld,
        };
        env.storage().persistent().set(
            &DataKey::EstateClaim(merkle_proof.distribution_id, leaf_index),
            &record,
        );
        env.events().publish(
            (symbol_short!("estclm"), deceased_holder),
            (claimant, legal_proof_hash, payout.net_amount),
        );
        payout
    }

    pub fn get_multi_currency_epoch(env: Env, distribution_id: u64) -> MultiCurrencyEpoch {
        merkle_claims::get_multi_currency_epoch(&env, distribution_id)
    }

    pub fn get_estate_claim(
        env: Env,
        distribution_id: u64,
        leaf_index: u32,
    ) -> Option<EstateClaimRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::EstateClaim(distribution_id, leaf_index))
    }

    pub fn get_transfer_agent_multisig(env: Env) -> Option<TransferAgentMultisig> {
        env.storage()
            .instance()
            .get(&DataKey::TransferAgentMultisig)
    }


    /// Opt in or out of receiving dividend claims as an AMM purchase of the
    /// distribution's asset token. The preference is shared by all claims.
    pub fn set_drip_preference(env: Env, holder: Address, enabled: bool) {
        drip::set_preference(&env, &holder, enabled);
    }

    pub fn get_drip_preference(env: Env, holder: Address) -> bool {
        drip::is_enabled(&env, &holder)
    }

    /// Configure the router and cap-table ledger used by opted-in legacy
    /// claims. The cap-table must separately authorize this contract as a
    /// registrar.
    pub fn configure_drip(env: Env, admin: Address, amm: Address, cap_table: Address) {
        Self::require_admin(&env, &admin);
        env.storage().instance().set(&DataKey::DripAmm, &amm);
        env.storage()
            .instance()
            .set(&DataKey::DripCapTable, &cap_table);
        env.events()
            .publish((symbol_short!("dripcfg"),), (amm, cap_table));
    }

    pub fn get_distribution(env: Env, id: u64) -> Distribution {
        env.storage()
            .persistent()
            .get(&DataKey::Distribution(id))
            .unwrap_or_else(|| panic_with_error!(env, Error::DistributionNotFound))
    }

    pub fn get_distributions_for_asset(env: Env, asset_token: Address) -> Vec<Distribution> {
        let all_ids: Vec<u64> = env
            .storage()
            .instance()
            .get(&DataKey::AllIds)
            .unwrap_or(Vec::new(&env));
        let mut out = Vec::new(&env);
        for id in all_ids.iter() {
            if let Some(dist) = Self::get_distribution_opt(&env, id) {
                if dist.asset_token == asset_token {
                    out.push_back(dist);
                }
            }
        }
        out
    }

    pub fn has_claimed(env: Env, id: u64, holder: Address) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::Claimed(id, holder))
    }

    /// Current contract ABI version, polled by the off-chain indexer.
    pub fn version(_env: Env) -> u64 {
        2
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

    fn get_distribution_opt(env: &Env, id: u64) -> Option<Distribution> {
        env.storage().persistent().get(&DataKey::Distribution(id))
    }

    fn record_claim(env: &Env, dist: &mut Distribution, amount: i128) {
        dist.distributed = dist.distributed.saturating_add(amount);
        if dist.distributed >= dist.total_amount {
            dist.completed = true;
        }
        env.storage()
            .persistent()
            .set(&DataKey::Distribution(dist.id), dist);
    }

    fn token_transfer(env: &Env, token: &Address, from: &Address, to: &Address, amount: i128) {
        let args: Vec<Val> = (from.clone(), to.clone(), amount).into_val(env);
        let _: () = env.invoke_contract(token, &Symbol::new(env, "transfer"), args);
    }

    fn token_balance(env: &Env, token: &Address, holder: &Address) -> i128 {
        let args: Vec<Val> = (holder.clone(),).into_val(env);
        env.invoke_contract(token, &Symbol::new(env, "balance"), args)
    }

    fn token_total_supply(env: &Env, token: &Address) -> i128 {
        let args: Vec<Val> = ().into_val(env);
        env.invoke_contract(token, &Symbol::new(env, "total_supply"), args)
    }
}

/// Dividend Reinvestment Program routing (AMM swap + cap-table recording).
pub mod drip;
mod merkle_claims;
/// Tax-withholding engine, deployed alongside the dividend contract and queried
/// for the per-jurisdiction withholding rate. Public so that its own clients
/// and fuzz target can be generated against it.
pub mod tax_withholding;

/// Issue #266: public module path for the jurisdictional withholding engine.
pub mod jurisdictional_tax;

#[cfg(test)]
mod test;
