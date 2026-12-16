use soroban_sdk::{
    contracttype, panic_with_error,
    xdr::{AccountId, PublicKey, ScAddress, ScVal, ToXdr, Uint256},
    Address, Bytes, BytesN, Env, Vec,
};

use crate::{DataKey, Distribution, Error};

const LEAF_DOMAIN: &[u8; 24] = b"tessera-dividend-leaf-v1";
const NODE_DOMAIN: &[u8; 24] = b"tessera-dividend-node-v1";

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootSlot {
    Current,
    Previous,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootMeta {
    pub distribution_id: u64,
    pub root: BytesN<32>,
    pub leaf_count: u32,
    pub epoch: u32,
    pub valid_until: u32,
    pub total_entitlement: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimProof {
    pub distribution_id: u64,
    pub holder: Address,
    pub entitlement: i128,
    pub siblings: Vec<BytesN<32>>,
}

pub(crate) fn commit_root(
    env: &Env,
    distribution_id: u64,
    root: BytesN<32>,
    leaf_count: u32,
    valid_until: u32,
    total_entitlement: i128,
) {
    if leaf_count == 0 || total_entitlement <= 0 || root == BytesN::from_array(env, &[0u8; 32]) {
        panic_with_error!(env, Error::InvalidMerkleRoot);
    }
    if env
        .storage()
        .persistent()
        .get::<DataKey, Distribution>(&DataKey::Distribution(distribution_id))
        .is_none()
    {
        panic_with_error!(env, Error::DistributionNotFound);
    }

    let current: Option<RootMeta> = env
        .storage()
        .instance()
        .get(&DataKey::RootMeta(RootSlot::Current));
    let previous: Option<RootMeta> = env
        .storage()
        .instance()
        .get(&DataKey::RootMeta(RootSlot::Previous));
    if current.as_ref().is_some_and(|meta| meta.root == root)
        || previous.as_ref().is_some_and(|meta| meta.root == root)
    {
        panic_with_error!(env, Error::InvalidMerkleRoot);
    }

    let epoch = current.as_ref().map(|meta| meta.epoch + 1).unwrap_or(1);
    if let Some(meta) = current {
        env.storage()
            .instance()
            .set(&DataKey::RootMeta(RootSlot::Previous), &meta);
    }
    let meta = RootMeta {
        distribution_id,
        root: root.clone(),
        leaf_count,
        epoch,
        valid_until,
        total_entitlement,
    };
    env.storage()
        .instance()
        .set(&DataKey::RootMeta(RootSlot::Current), &meta);
    env.storage()
        .temporary()
        .set(&DataKey::DistributionRoot, &root);
    env.events().publish(
        (soroban_sdk::symbol_short!("mrklroot"), distribution_id),
        (root, leaf_count, epoch),
    );
}

pub(crate) fn current_root(env: &Env) -> Option<RootMeta> {
    env.storage()
        .instance()
        .get(&DataKey::RootMeta(RootSlot::Current))
}

pub(crate) fn previous_root(env: &Env) -> Option<RootMeta> {
    env.storage()
        .instance()
        .get(&DataKey::RootMeta(RootSlot::Previous))
}

pub(crate) fn sync_root_cache(env: &Env) {
    if let Some(meta) = current_root(env) {
        env.storage()
            .temporary()
            .set(&DataKey::DistributionRoot, &meta.root);
    }
}

pub(crate) fn claimed(env: &Env, distribution_id: u64, holder: &Address) -> bool {
    paid(env, distribution_id, holder) > 0
}

pub(crate) fn paid(env: &Env, distribution_id: u64, holder: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&DataKey::Paid(distribution_id, holder.clone()))
        .unwrap_or(0)
}

pub(crate) fn claim(
    env: &Env,
    proof: &ClaimProof,
    leaf_index: u32,
    transfer: impl FnOnce(&Address, i128),
) -> i128 {
    if holder_key(env, &proof.holder).is_none() {
        panic_with_error!(env, Error::InvalidClaimHolder);
    }
    let meta = [RootSlot::Current, RootSlot::Previous]
        .into_iter()
        .filter_map(|slot| {
            env.storage()
                .instance()
                .get::<DataKey, RootMeta>(&DataKey::RootMeta(slot))
        })
        .find(|meta| {
            meta.distribution_id == proof.distribution_id
                && env.ledger().sequence() <= meta.valid_until
                && verify(env, meta, proof, leaf_index)
        })
        .unwrap_or_else(|| panic_with_error!(env, Error::InvalidMerkleProof));

    let word_index = leaf_index / 256;
    let bit = leaf_index % 256;
    let key = DataKey::ClaimedWord(meta.epoch, word_index);
    let mut word: BytesN<32> = env
        .storage()
        .persistent()
        .get(&key)
        .unwrap_or_else(|| BytesN::from_array(env, &[0u8; 32]));
    if bit_set(&word, bit) {
        panic_with_error!(env, Error::AlreadyClaimed);
    }

    let paid_key = DataKey::Paid(proof.distribution_id, proof.holder.clone());
    let already_paid: i128 = env.storage().persistent().get(&paid_key).unwrap_or(0);
    let due = proof.entitlement - already_paid;
    if due <= 0 {
        panic_with_error!(env, Error::NothingToClaim);
    }

    transfer(&proof.holder, due);

    set_bit(&mut word, bit);
    env.storage().persistent().set(&key, &word);
    env.storage()
        .persistent()
        .set(&paid_key, &(already_paid + due));
    env.events().publish(
        (soroban_sdk::symbol_short!("mrklclm"), proof.holder.clone()),
        (proof.distribution_id, leaf_index, due),
    );
    due
}

pub(crate) fn verify(env: &Env, meta: &RootMeta, proof: &ClaimProof, leaf_index: u32) -> bool {
    if leaf_index >= meta.leaf_count || proof.entitlement < 0 {
        return false;
    }
    let holder = match holder_key(env, &proof.holder) {
        Some(holder) => holder,
        None => return false,
    };
    if proof.siblings.len() != expected_proof_len(meta.leaf_count, leaf_index) {
        return false;
    }

    let mut current = leaf_hash(
        env,
        proof.distribution_id,
        leaf_index,
        &holder,
        proof.entitlement,
    );
    let mut index = leaf_index;
    let mut size = meta.leaf_count;
    let mut used = 0u32;
    while size > 1 {
        if index ^ 1 < size {
            let sibling = match proof.siblings.get(used) {
                Some(sibling) => sibling,
                None => return false,
            };
            current = if index % 2 == 0 {
                node_hash(env, &current, &sibling)
            } else {
                node_hash(env, &sibling, &current)
            };
            used += 1;
        }
        index /= 2;
        size = size.div_ceil(2);
    }
    used == proof.siblings.len() && current == meta.root
}

fn expected_proof_len(leaf_count: u32, mut index: u32) -> u32 {
    let mut size = leaf_count;
    let mut len = 0;
    while size > 1 {
        if index ^ 1 < size {
            len += 1;
        }
        index /= 2;
        size = size.div_ceil(2);
    }
    len
}

fn leaf_hash(
    env: &Env,
    distribution_id: u64,
    leaf_index: u32,
    holder: &BytesN<32>,
    entitlement: i128,
) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_array(env, LEAF_DOMAIN));
    preimage.append(&Bytes::from_array(env, &distribution_id.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &leaf_index.to_be_bytes()));
    preimage.append(&holder.clone().into());
    preimage.append(&Bytes::from_array(env, &entitlement.to_be_bytes()));
    env.crypto().sha256(&preimage).into()
}

fn node_hash(env: &Env, left: &BytesN<32>, right: &BytesN<32>) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_array(env, NODE_DOMAIN));
    preimage.append(&left.clone().into());
    preimage.append(&right.clone().into());
    env.crypto().sha256(&preimage).into()
}

fn holder_key(env: &Env, holder: &Address) -> Option<BytesN<32>> {
    match ScVal::from(holder.clone()) {
        ScVal::Address(ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
            Uint256(key),
        )))) => Some(BytesN::from_array(env, &key)),
        _ => None,
    }
}

fn bit_set(word: &BytesN<32>, bit: u32) -> bool {
    let value = word.get((bit / 8) as u32).unwrap();
    (value >> (bit % 8)) & 1 == 1
}

fn set_bit(word: &mut BytesN<32>, bit: u32) {
    let index = (bit / 8) as u32;
    let value = word.get(index).unwrap() | (1u8 << (bit % 8));
    word.set(index, value);
}

// ===========================================================================
// Issue #541: Multi-currency Merkle leaves, statutory escheatment sweep,
// and compliance-gated estate claims
// ===========================================================================

const MULTI_LEAF_DOMAIN: &[u8] = b"tessera-dividend-mleaf-v2";

/// Input funding allocation for one payout token in a multi-currency epoch.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenAllocation {
    pub token: Address,
    pub total_amount: i128,
}

/// Per-token accounting bucket within a multi-currency distribution epoch.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenPool {
    pub token: Address,
    pub total_amount: i128,
    pub claimed_net: i128,
    pub tax_withheld: i128,
    pub escheated: i128,
}

/// Multi-currency Merkle epoch configuration and live accounting state.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultiCurrencyEpoch {
    pub distribution_id: u64,
    pub root: BytesN<32>,
    pub leaf_count: u32,
    pub epoch: u32,
    pub valid_until: u32,
    pub escheatment_deadline_ledger: u32,
    pub custodian_escrow: Address,
    pub tax_treasury: Address,
    pub escheated: bool,
    pub unclaimed_manifest_hash: BytesN<32>,
    pub pools: Vec<TokenPool>,
}

/// Merkle claim proof for a multi-currency leaf `(holder, payout_token, gross_amount, tax_bps)`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultiCurrencyClaimProof {
    pub distribution_id: u64,
    pub holder: Address,
    pub payout_token: Address,
    pub gross_amount: i128,
    pub tax_bps: u32,
    pub siblings: Vec<BytesN<32>>,
}

/// Breakdown of a settled multi-currency claim (`net_amount + tax_withheld == gross_amount`).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimPayout {
    pub gross_amount: i128,
    pub tax_withheld: i128,
    pub net_amount: i128,
}

/// On-chain receipt emitted and returned by an atomic statutory escheatment sweep.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscheatmentReceipt {
    pub distribution_id: u64,
    pub custodian_escrow: Address,
    pub unclaimed_manifest_hash: BytesN<32>,
    pub swept_pools: Vec<TokenPool>,
    pub swept_at_ledger: u32,
}

/// Audit record stored when a compliance transfer-agent multisig settles an estate claim.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EstateClaimRecord {
    pub distribution_id: u64,
    pub deceased_holder: Address,
    pub claimant: Address,
    pub payout_token: Address,
    pub legal_proof_hash: BytesN<32>,
    pub net_amount: i128,
    pub tax_withheld: i128,
}

/// Transfer-agent multisig configuration gating `claim_for_estate`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferAgentMultisig {
    pub compliance_contract: Address,
    pub agents: Vec<Address>,
    pub threshold: u32,
}

/// Canonical domain-separated hash for a multi-currency leaf:
/// `SHA-256(MULTI_LEAF_DOMAIN || distribution_id || leaf_index || holder_xdr || payout_token_xdr || gross_amount || tax_bps)`.
pub fn multi_leaf_hash(
    env: &Env,
    distribution_id: u64,
    leaf_index: u32,
    holder: &Address,
    payout_token: &Address,
    gross_amount: i128,
    tax_bps: u32,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, MULTI_LEAF_DOMAIN);
    preimage.append(&Bytes::from_array(env, &distribution_id.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &leaf_index.to_be_bytes()));
    preimage.append(&holder.to_xdr(env));
    preimage.append(&payout_token.to_xdr(env));
    preimage.append(&Bytes::from_array(env, &gross_amount.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &tax_bps.to_be_bytes()));
    env.crypto().sha256(&preimage).into()
}

/// Public wrapper around the canonical internal Merkle node hash.
pub fn merkle_node_hash(env: &Env, left: &BytesN<32>, right: &BytesN<32>) -> BytesN<32> {
    node_hash(env, left, right)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn init_multi_currency_epoch(
    env: &Env,
    distribution_id: u64,
    root: BytesN<32>,
    leaf_count: u32,
    valid_until: u32,
    escheatment_deadline_ledger: u32,
    custodian_escrow: Address,
    tax_treasury: Address,
    pools: Vec<TokenPool>,
) -> MultiCurrencyEpoch {
    if leaf_count == 0 || root == BytesN::from_array(env, &[0u8; 32]) {
        panic_with_error!(env, Error::InvalidMerkleRoot);
    }
    if pools.is_empty()
        || escheatment_deadline_ledger <= env.ledger().sequence()
        || valid_until > escheatment_deadline_ledger
    {
        panic_with_error!(env, Error::InvalidPoolConfig);
    }
    // Validate unique tokens and strictly positive pool funding.
    for i in 0..pools.len() {
        let p = pools.get(i).unwrap();
        if p.total_amount <= 0 || p.claimed_net != 0 || p.tax_withheld != 0 || p.escheated != 0 {
            panic_with_error!(env, Error::InvalidPoolConfig);
        }
        for j in (i + 1)..pools.len() {
            if pools.get(j).unwrap().token == p.token {
                panic_with_error!(env, Error::InvalidPoolConfig);
            }
        }
    }

    let epoch = MultiCurrencyEpoch {
        distribution_id,
        root: root.clone(),
        leaf_count,
        epoch: 1,
        valid_until,
        escheatment_deadline_ledger,
        custodian_escrow,
        tax_treasury,
        escheated: false,
        unclaimed_manifest_hash: BytesN::from_array(env, &[0u8; 32]),
        pools,
    };
    env.storage()
        .persistent()
        .set(&DataKey::MultiEpoch(distribution_id), &epoch);
    env.events().publish(
        (soroban_sdk::symbol_short!("mcepch"), distribution_id),
        (root, leaf_count, escheatment_deadline_ledger),
    );
    epoch
}

pub(crate) fn get_multi_currency_epoch(env: &Env, distribution_id: u64) -> MultiCurrencyEpoch {
    env.storage()
        .persistent()
        .get(&DataKey::MultiEpoch(distribution_id))
        .unwrap_or_else(|| panic_with_error!(env, Error::DistributionNotFound))
}

pub(crate) fn verify_multi_currency(
    env: &Env,
    epoch: &MultiCurrencyEpoch,
    proof: &MultiCurrencyClaimProof,
    leaf_index: u32,
) -> bool {
    if leaf_index >= epoch.leaf_count || proof.gross_amount <= 0 || proof.tax_bps > 10_000 {
        return false;
    }
    if proof.siblings.len() != expected_proof_len(epoch.leaf_count, leaf_index) {
        return false;
    }
    let mut current = multi_leaf_hash(
        env,
        proof.distribution_id,
        leaf_index,
        &proof.holder,
        &proof.payout_token,
        proof.gross_amount,
        proof.tax_bps,
    );
    let mut index = leaf_index;
    let mut size = epoch.leaf_count;
    let mut used = 0u32;
    while size > 1 {
        if index ^ 1 < size {
            let sibling = match proof.siblings.get(used) {
                Some(s) => s,
                None => return false,
            };
            current = if index % 2 == 0 {
                node_hash(env, &current, &sibling)
            } else {
                node_hash(env, &sibling, &current)
            };
            used += 1;
        }
        index /= 2;
        size = size.div_ceil(2);
    }
    used == proof.siblings.len() && current == epoch.root
}

pub(crate) fn claim_multi_currency_for_recipient(
    env: &Env,
    proof: &MultiCurrencyClaimProof,
    leaf_index: u32,
    recipient: &Address,
    mut transfer_token: impl FnMut(&Address, &Address, i128),
) -> ClaimPayout {
    if proof.gross_amount <= 0 {
        panic_with_error!(env, Error::InvalidAmount);
    }
    if proof.tax_bps > 10_000 {
        panic_with_error!(env, Error::InvalidTaxBps);
    }

    let mut epoch = get_multi_currency_epoch(env, proof.distribution_id);
    if epoch.escheated {
        panic_with_error!(env, Error::AlreadyEscheated);
    }
    let now = env.ledger().sequence();
    if now > epoch.valid_until || now >= epoch.escheatment_deadline_ledger {
        panic_with_error!(env, Error::InvalidMerkleProof);
    }
    if !verify_multi_currency(env, &epoch, proof, leaf_index) {
        panic_with_error!(env, Error::InvalidMerkleProof);
    }

    let word_index = leaf_index / 256;
    let bit = leaf_index % 256;
    let word_key = DataKey::MultiClaimedWord(proof.distribution_id, word_index);
    let mut word: BytesN<32> = env
        .storage()
        .persistent()
        .get(&word_key)
        .unwrap_or_else(|| BytesN::from_array(env, &[0u8; 32]));
    if bit_set(&word, bit) {
        panic_with_error!(env, Error::AlreadyClaimed);
    }

    let tax_withheld = proof
        .gross_amount
        .checked_mul(i128::from(proof.tax_bps))
        .unwrap_or_else(|| panic_with_error!(env, Error::InvalidAmount))
        / 10_000;
    let net_amount = proof.gross_amount - tax_withheld;

    // Locate and update the matching payout token pool.
    let mut matched_idx: Option<u32> = None;
    for i in 0..epoch.pools.len() {
        let mut pool = epoch.pools.get(i).unwrap();
        if pool.token == proof.payout_token {
            let accounted = pool
                .claimed_net
                .checked_add(pool.tax_withheld)
                .and_then(|v| v.checked_add(pool.escheated))
                .and_then(|v| v.checked_add(proof.gross_amount))
                .unwrap_or_else(|| panic_with_error!(env, Error::InvalidAmount));
            if accounted > pool.total_amount {
                panic_with_error!(env, Error::InvalidAmount);
            }
            pool.claimed_net += net_amount;
            pool.tax_withheld += tax_withheld;
            epoch.pools.set(i, pool);
            matched_idx = Some(i);
            break;
        }
    }
    if matched_idx.is_none() {
        panic_with_error!(env, Error::InvalidPoolConfig);
    }

    if net_amount > 0 {
        transfer_token(&proof.payout_token, recipient, net_amount);
    }
    if tax_withheld > 0 {
        transfer_token(&proof.payout_token, &epoch.tax_treasury, tax_withheld);
    }

    set_bit(&mut word, bit);
    env.storage().persistent().set(&word_key, &word);
    env.storage()
        .persistent()
        .set(&DataKey::MultiEpoch(proof.distribution_id), &epoch);

    env.events().publish(
        (soroban_sdk::symbol_short!("mcclm"), recipient.clone()),
        (proof.distribution_id, leaf_index, net_amount, tax_withheld),
    );

    ClaimPayout {
        gross_amount: proof.gross_amount,
        tax_withheld,
        net_amount,
    }
}

pub(crate) fn sweep_escheatment(
    env: &Env,
    distribution_id: u64,
    unclaimed_manifest_hash: BytesN<32>,
    mut transfer_token: impl FnMut(&Address, &Address, i128),
) -> EscheatmentReceipt {
    if unclaimed_manifest_hash == BytesN::from_array(env, &[0u8; 32]) {
        panic_with_error!(env, Error::InvalidManifestHash);
    }
    let mut epoch = get_multi_currency_epoch(env, distribution_id);
    if epoch.escheated {
        panic_with_error!(env, Error::AlreadyEscheated);
    }
    let now = env.ledger().sequence();
    if now < epoch.escheatment_deadline_ledger {
        panic_with_error!(env, Error::EscheatmentNotReached);
    }

    let custodian = epoch.custodian_escrow.clone();
    for i in 0..epoch.pools.len() {
        let mut pool = epoch.pools.get(i).unwrap();
        let disbursed = pool
            .claimed_net
            .checked_add(pool.tax_withheld)
            .and_then(|v| v.checked_add(pool.escheated))
            .unwrap_or_else(|| panic_with_error!(env, Error::InvalidAmount));
        let unclaimed = pool.total_amount.saturating_sub(disbursed);
        if unclaimed > 0 {
            transfer_token(&pool.token, &custodian, unclaimed);
            pool.escheated += unclaimed;
            epoch.pools.set(i, pool);
        }
    }

    epoch.escheated = true;
    epoch.unclaimed_manifest_hash = unclaimed_manifest_hash.clone();
    env.storage()
        .persistent()
        .set(&DataKey::MultiEpoch(distribution_id), &epoch);

    env.events().publish(
        (soroban_sdk::symbol_short!("escheat"), distribution_id),
        (custodian.clone(), unclaimed_manifest_hash.clone(), now),
    );

    EscheatmentReceipt {
        distribution_id,
        custodian_escrow: custodian,
        unclaimed_manifest_hash,
        swept_pools: epoch.pools,
        swept_at_ledger: now,
    }
}
