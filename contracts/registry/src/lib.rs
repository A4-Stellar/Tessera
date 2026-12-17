//! Registry contract — good-faith reconstruction of the deployed testnet
//! contract at `CBX5SMLTXX6JP4HA5GQIO2V6QM7WCUGL2GZ6D4U773HMRI6RXISKPUR3`,
//! built from `docs/app/docs/contracts/registry/page.mdx` and cross-checked
//! against the `RawAssetEntry` shape `api/src/indexer/mod.rs` already
//! decodes from that live contract. See the repository root `contracts/`
//! entry in the pull request description for the full reconstruction
//! caveat: this is not the original deployed bytecode, which was never
//! present in this repository.
#![no_std]

pub mod mpt;
#[cfg(test)]
mod mpt_benchmark;

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, Address,
    BytesN, Env, String, Vec,
};

/// A registered tokenized real-world asset.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetEntry {
    pub id: u64,
    pub token_contract: Address,
    pub issuer: Address,
    pub name: String,
    pub asset_type: String,
    pub valuation: i128,
    pub created_at: u32,
    pub active: bool,
}

/// Attached legal prospectus and cryptographic hash attestation (Issue #87).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProspectusRecord {
    pub asset_id: u64,
    pub prospectus_cid: String,
    pub prospectus_hash: BytesN<32>,
    pub ledger: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    AssetNotFound = 4,
    InvalidValuation = 5,
    /// Appended for issue #11 (upgradeable contract pattern + emergency
    /// pause): mutating calls are rejected while the contract is paused.
    /// Placed after the highest pre-existing error code (5) rather than
    /// renumbering anything.
    Paused = 6,
    InvalidMptProof = 7,
    AssetNotRetired = 8,
    AssetAlreadyPruned = 9,
    InvalidAssetId = 10,
}

/// Lifecycle state of a registered asset for MPT pruning & state sync.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AssetStatus {
    Active,
    Inactive,
    Retired,
    Pruned,
}

#[derive(Clone)]
#[contracttype]
enum DataKey {
    Admin,
    NextId,
    AllIds,
    Asset(u64),
    MptRoot,
    MptRootCache,
    MptNode(BytesN<32>),
    Prospectus(u64),
    ProspectusHistory(u64),
    RetiredAsset(u64),
    PrunedAsset(u64),
    AssetIdByKey(BytesN<32>),
    LastTtlBumpLedger,
}

#[contract]
pub struct RegistryContract;

#[contractimpl]
impl RegistryContract {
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

    pub fn register_asset(
        env: Env,
        issuer: Address,
        token_contract: Address,
        name: String,
        asset_type: String,
        valuation: i128,
    ) -> u64 {
        Self::require_not_paused(&env);
        Self::require_initialized(&env);
        issuer.require_auth();
        if valuation < 0 {
            panic_with_error!(env, Error::InvalidValuation);
        }

        let id: u64 = env.storage().instance().get(&DataKey::NextId).unwrap();
        env.storage().instance().set(&DataKey::NextId, &(id + 1));

        let entry = AssetEntry {
            id,
            token_contract,
            issuer: issuer.clone(),
            name,
            asset_type,
            valuation,
            created_at: env.ledger().sequence(),
            active: true,
        };
        env.storage().persistent().set(&DataKey::Asset(id), &entry);
        mpt::insert(&env, &entry);

        let mut all_ids: Vec<u64> = env.storage().instance().get(&DataKey::AllIds).unwrap();
        all_ids.push_back(id);
        env.storage().instance().set(&DataKey::AllIds, &all_ids);

        env.events()
            .publish((symbol_short!("register"), issuer), id);
        id
    }

    pub fn get_asset(env: Env, asset_id: u64) -> AssetEntry {
        Self::asset_or_panic(&env, asset_id)
    }

    pub fn get_proof(env: Env, asset_id: u64) -> mpt::MptProof {
        let entry = Self::asset_or_panic(&env, asset_id);
        let proof = mpt::proof(&env, asset_id, &entry);
        mpt::assert_valid_proof(&env, &proof);
        proof
    }

    pub fn verify_mpt_proof(env: Env, proof: mpt::MptProof) -> bool {
        mpt::verify(&env, &proof)
    }

    pub fn get_mpt_root(env: Env) -> BytesN<32> {
        mpt::sync_root_cache(&env);
        mpt::cached_root(&env)
    }

    /// Canonical 32-byte asset identifier for `asset_id` (big-endian `u64`
    /// right-aligned in 32 bytes).
    pub fn asset_key(env: Env, asset_id: u64) -> BytesN<32> {
        Self::encode_asset_key(&env, asset_id)
    }

    /// Query the lifecycle status of `asset_id`.
    pub fn asset_status(env: Env, asset_id: u64) -> AssetStatus {
        let entry = Self::asset_or_panic(&env, asset_id);
        if env
            .storage()
            .persistent()
            .get::<DataKey, bool>(&DataKey::PrunedAsset(asset_id))
            .unwrap_or(false)
        {
            AssetStatus::Pruned
        } else if env
            .storage()
            .persistent()
            .get::<DataKey, bool>(&DataKey::RetiredAsset(asset_id))
            .unwrap_or(false)
        {
            AssetStatus::Retired
        } else if entry.active {
            AssetStatus::Active
        } else {
            AssetStatus::Inactive
        }
    }

    /// Transition an asset to `Retired` (admin only), making its MPT leaf
    /// eligible for permissionless subtree pruning via [`Self::prune_retired_assets`].
    /// Returns the asset's canonical 32-byte key.
    pub fn retire_asset(env: Env, admin: Address, asset_id: u64) -> BytesN<32> {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        let mut entry = Self::asset_or_panic(&env, asset_id);
        entry.active = false;
        env.storage()
            .persistent()
            .set(&DataKey::Asset(asset_id), &entry);
        env.storage()
            .persistent()
            .set(&DataKey::RetiredAsset(asset_id), &true);
        mpt::insert(&env, &entry);

        let key = Self::encode_asset_key(&env, asset_id);
        env.storage()
            .persistent()
            .set(&DataKey::AssetIdByKey(key.clone()), &asset_id);

        env.events()
            .publish((symbol_short!("retired"),), (asset_id, key.clone()));
        key
    }

    /// Permissionlessly prune retired assets from the on-chain MPT, compacting
    /// single-child extension nodes and reclaiming Soroban persistent storage rent.
    pub fn prune_retired_assets(env: Env, asset_ids: Vec<BytesN<32>>) -> mpt::PruneReport {
        Self::require_not_paused(&env);
        Self::require_initialized(&env);

        let mut pruned_count: u32 = 0;
        let mut nodes_removed: u32 = 0;
        let mut extensions_compacted: u32 = 0;
        let mut current_root = mpt::root(&env);

        for raw_id in asset_ids.iter() {
            let asset_id = Self::decode_asset_key(&env, &raw_id);
            let _ = Self::asset_or_panic(&env, asset_id);

            if env
                .storage()
                .persistent()
                .get::<DataKey, bool>(&DataKey::PrunedAsset(asset_id))
                .unwrap_or(false)
            {
                panic_with_error!(env, Error::AssetAlreadyPruned);
            }
            if !env
                .storage()
                .persistent()
                .get::<DataKey, bool>(&DataKey::RetiredAsset(asset_id))
                .unwrap_or(false)
            {
                panic_with_error!(env, Error::AssetNotRetired);
            }

            let (removed, compacted, next_root) = mpt::prune(&env, asset_id);
            env.storage()
                .persistent()
                .set(&DataKey::PrunedAsset(asset_id), &true);

            pruned_count = pruned_count.saturating_add(1);
            nodes_removed = nodes_removed.saturating_add(removed);
            extensions_compacted = extensions_compacted.saturating_add(compacted);
            current_root = next_root;
        }

        let report = mpt::PruneReport {
            pruned_count,
            nodes_removed,
            extensions_compacted,
            new_root: current_root,
        };
        env.events()
            .publish((symbol_short!("pruned"),), report.clone());
        report
    }

    /// Verify a batch of `MptProof`s against `root`, sharing common internal
    /// trie nodes during verification.
    pub fn verify_batch_proof(
        env: Env,
        root: BytesN<32>,
        proofs: Vec<mpt::MptProof>,
    ) -> bool {
        mpt::verify_batch(&env, &root, &proofs)
    }

    /// Generate a deduplicated `CompactBatchProof` for `asset_ids` that shares
    /// common internal trie nodes and omits empty branch slots (>50% smaller
    /// than sending individual `MptProof`s).
    pub fn get_compact_batch_proof(env: Env, asset_ids: Vec<u64>) -> mpt::CompactBatchProof {
        let mut proofs = Vec::new(&env);
        for id in asset_ids.iter() {
            let entry = Self::asset_or_panic(&env, id);
            proofs.push_back(mpt::proof(&env, id, &entry));
        }
        mpt::compress_batch(&env, &proofs)
    }

    /// Verify a deduplicated `CompactBatchProof` against `root`.
    pub fn verify_compact_batch_proof(
        env: Env,
        root: BytesN<32>,
        batch: mpt::CompactBatchProof,
    ) -> bool {
        mpt::verify_compact_batch(&env, &root, &batch)
    }

    /// Expose ledger TTL bump automation metadata so indexers and keepers can
    /// prevent archival of active MPT branches.
    pub fn get_ttl_bump_metadata(env: Env) -> mpt::TtlBumpMetadata {
        mpt::ttl_bump_metadata(&env)
    }

    /// Permissionlessly bump persistent storage TTLs for active MPT branch nodes.
    pub fn bump_active_branch_ttls(env: Env, node_hashes: Vec<BytesN<32>>) -> u32 {
        Self::require_initialized(&env);
        mpt::bump_active_ttls(&env, &node_hashes)
    }

    pub fn get_assets_page(env: Env, start: u64, limit: u64) -> Vec<AssetEntry> {
        let all_ids: Vec<u64> = env
            .storage()
            .instance()
            .get(&DataKey::AllIds)
            .unwrap_or(Vec::new(&env));
        let mut out = Vec::new(&env);
        if start >= all_ids.len() as u64 || limit == 0 {
            return out;
        }
        let end = ((start + limit) as u64).min(all_ids.len() as u64);
        let mut index = start;
        while index < end {
            let id = all_ids.get(index as u32).unwrap();
            if let Some(entry) = env
                .storage()
                .persistent()
                .get::<DataKey, AssetEntry>(&DataKey::Asset(id))
            {
                out.push_back(entry);
            }
            index += 1;
        }
        out
    }

    pub fn get_assets_by_issuer(env: Env, issuer: Address) -> Vec<AssetEntry> {
        Self::filter_assets(&env, |entry| entry.issuer == issuer)
    }

    pub fn get_assets_by_type(env: Env, asset_type: String) -> Vec<AssetEntry> {
        Self::filter_assets(&env, |entry| entry.asset_type == asset_type)
    }

    pub fn get_all_assets(env: Env) -> Vec<AssetEntry> {
        Self::filter_assets(&env, |_| true)
    }

    pub fn deactivate_asset(env: Env, admin: Address, asset_id: u64) {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);

        let mut entry = Self::asset_or_panic(&env, asset_id);
        entry.active = false;
        env.storage()
            .persistent()
            .set(&DataKey::Asset(asset_id), &entry);
        mpt::insert(&env, &entry);

        env.events()
            .publish((symbol_short!("deactvate"),), asset_id);
    }

    pub fn total_value_locked(env: Env) -> i128 {
        Self::filter_assets(&env, |entry| entry.active)
            .iter()
            .map(|entry| entry.valuation)
            .fold(0i128, |acc, v| acc.saturating_add(v))
    }

    pub fn asset_count(env: Env) -> u64 {
        let all_ids: Vec<u64> = env
            .storage()
            .instance()
            .get(&DataKey::AllIds)
            .unwrap_or(Vec::new(&env));
        all_ids.len() as u64
    }

    // ---- issue #87: prospectus tokenisation & on-chain hash attestation ----

    pub fn attach_prospectus(
        env: Env,
        admin: Address,
        asset_id: u64,
        prospectus_cid: String,
        prospectus_hash: BytesN<32>,
    ) -> ProspectusRecord {
        Self::require_not_paused(&env);
        Self::require_admin(&env, &admin);
        let _ = Self::asset_or_panic(&env, asset_id);

        let record = ProspectusRecord {
            asset_id,
            prospectus_cid,
            prospectus_hash,
            ledger: env.ledger().sequence(),
        };

        env.storage()
            .persistent()
            .set(&DataKey::Prospectus(asset_id), &record);

        let mut history: Vec<ProspectusRecord> = env
            .storage()
            .persistent()
            .get(&DataKey::ProspectusHistory(asset_id))
            .unwrap_or(Vec::new(&env));
        history.push_back(record.clone());
        env.storage()
            .persistent()
            .set(&DataKey::ProspectusHistory(asset_id), &history);

        env.events()
            .publish((symbol_short!("prospect"), asset_id), record.ledger);

        record
    }

    pub fn get_prospectus(env: Env, asset_id: u64) -> ProspectusRecord {
        env.storage()
            .persistent()
            .get(&DataKey::Prospectus(asset_id))
            .unwrap_or_else(|| panic_with_error!(env, Error::AssetNotFound))
    }

    pub fn get_prospectus_history(env: Env, asset_id: u64) -> Vec<ProspectusRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::ProspectusHistory(asset_id))
            .unwrap_or(Vec::new(&env))
    }

    /// Current contract ABI version, polled by the off-chain indexer
    /// (`api/src/indexer/mod.rs::check_abi`) before it trusts this
    /// contract's other return shapes.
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

    /// Migrate this contract to a new WASM build without losing storage.
    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        Self::require_admin(&env, &admin);
        tessera_common::upgrade(&env, new_wasm_hash);
    }

    // ---- internal ----

    fn require_initialized(env: &Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized))
    }

    fn require_admin(env: &Env, admin: &Address) {
        let stored_admin = Self::require_initialized(env);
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

    fn asset_or_panic(env: &Env, asset_id: u64) -> AssetEntry {
        env.storage()
            .persistent()
            .get(&DataKey::Asset(asset_id))
            .unwrap_or_else(|| panic_with_error!(env, Error::AssetNotFound))
    }

    fn encode_asset_key(env: &Env, asset_id: u64) -> BytesN<32> {
        let mut bytes = [0u8; 32];
        bytes[24..32].copy_from_slice(&asset_id.to_be_bytes());
        BytesN::from_array(env, &bytes)
    }

    fn decode_asset_key(env: &Env, raw: &BytesN<32>) -> u64 {
        if let Some(id) = env
            .storage()
            .persistent()
            .get::<DataKey, u64>(&DataKey::AssetIdByKey(raw.clone()))
        {
            return id;
        }
        let arr = raw.to_array();
        if arr[..24].iter().any(|&b| b != 0) {
            panic_with_error!(env, Error::InvalidAssetId);
        }
        let mut id_bytes = [0u8; 8];
        id_bytes.copy_from_slice(&arr[24..32]);
        u64::from_be_bytes(id_bytes)
    }

    fn filter_assets(env: &Env, predicate: impl Fn(&AssetEntry) -> bool) -> Vec<AssetEntry> {
        let all_ids: Vec<u64> = env
            .storage()
            .instance()
            .get(&DataKey::AllIds)
            .unwrap_or(Vec::new(env));
        let mut out = Vec::new(env);
        for id in all_ids.iter() {
            if let Some(entry) = env
                .storage()
                .persistent()
                .get::<DataKey, AssetEntry>(&DataKey::Asset(id))
            {
                if predicate(&entry) {
                    out.push_back(entry);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod test_prospectus {
    use super::*;
    use soroban_sdk::{testutils::Address as _, Env};

    #[test]
    fn test_prospectus_attestation_and_history() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(RegistryContract, ());
        let client = RegistryContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let issuer = Address::generate(&env);
        let token = Address::generate(&env);

        client.initialize(&admin);
        let asset_id = client.register_asset(
            &issuer,
            &token,
            &String::from_str(&env, "Real Estate Asset"),
            &String::from_str(&env, "real-estate"),
            &10_000_000,
        );

        let cid = String::from_str(&env, "bafybeicid1234567890");
        let hash = BytesN::from_array(&env, &[7u8; 32]);

        let record = client.attach_prospectus(&admin, &asset_id, &cid, &hash);
        assert_eq!(record.asset_id, asset_id);
        assert_eq!(record.prospectus_cid, cid);
        assert_eq!(record.prospectus_hash, hash);

        let fetched = client.get_prospectus(&asset_id);
        assert_eq!(fetched, record);

        // Append an amendment
        let cid2 = String::from_str(&env, "bafybeiamendment2");
        let hash2 = BytesN::from_array(&env, &[9u8; 32]);
        let record2 = client.attach_prospectus(&admin, &asset_id, &cid2, &hash2);
        assert_eq!(record2.prospectus_cid, cid2);

        let latest = client.get_prospectus(&asset_id);
        assert_eq!(latest.prospectus_cid, cid2);

        let history = client.get_prospectus_history(&asset_id);
        assert_eq!(history.len(), 2);
        assert_eq!(history.get(0).unwrap().prospectus_cid, cid);
        assert_eq!(history.get(1).unwrap().prospectus_cid, cid2);
    }

    #[test]
    fn test_retire_prune_batch_proof_and_ttl_metadata() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(RegistryContract, ());
        let client = RegistryContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let issuer = Address::generate(&env);
        client.initialize(&admin);

        let name = String::from_str(&env, "Asset");
        let ty = String::from_str(&env, "equity");
        let id0 = client.register_asset(&issuer, &Address::generate(&env), &name, &ty, &100);
        let id1 = client.register_asset(&issuer, &Address::generate(&env), &name, &ty, &200);
        let id2 = client.register_asset(&issuer, &Address::generate(&env), &name, &ty, &300);

        assert_eq!(client.asset_status(&id0), AssetStatus::Active);

        // Pruning an active (non-retired) asset must fail.
        let mut bad = Vec::new(&env);
        bad.push_back(client.asset_key(&id1));
        assert!(client.try_prune_retired_assets(&bad).is_err());

        // Retire asset 1 and prune it permissionlessly.
        let key1 = client.retire_asset(&admin, &id1);
        assert_eq!(client.asset_status(&id1), AssetStatus::Retired);
        let mut to_prune = Vec::new(&env);
        to_prune.push_back(key1);
        let report = client.prune_retired_assets(&to_prune);
        assert_eq!(report.pruned_count, 1);
        assert_eq!(client.asset_status(&id1), AssetStatus::Pruned);

        // Double pruning must fail.
        assert!(client.try_prune_retired_assets(&to_prune).is_err());

        // Batch proof for surviving assets (0 and 2) verifies; tampered fails.
        let root = client.get_mpt_root();
        let mut proofs = Vec::new(&env);
        proofs.push_back(client.get_proof(&id0));
        proofs.push_back(client.get_proof(&id2));
        assert!(client.verify_batch_proof(&root, &proofs));

        let wrong_root = BytesN::from_array(&env, &[0xAA; 32]);
        assert!(!client.verify_batch_proof(&wrong_root, &proofs));

        // TTL bump metadata exposes active nodes and keeper bump works.
        let meta = client.get_ttl_bump_metadata();
        assert!(meta.active_node_count > 0);
        let bumped = client.bump_active_branch_ttls(&meta.active_node_hashes);
        assert_eq!(bumped, meta.active_node_count);
    }
}
