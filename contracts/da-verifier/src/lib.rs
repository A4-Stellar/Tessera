#![no_std]

//! EigenDA DA-proof verifier (issues #469, #545).
//!
//! The indexer exposes `GET /v1/assets/:id/da-proof`, which returns an
//! aggregate BLS signature together with the operator public keys, their stake
//! weights and a signer bitmap. This contract re-checks:
//!
//! 1. that the selected operators represent >= 80% of the total stake;
//! 2. that the aggregate signature verifies under the aggregate public key
//!    using a BLS12-381 pairing check over the domain-separated blob header
//!    and MMR root;
//! 3. epoch-indexed BLS operator-set commitments (`OperatorSetEpoch`) rotatable
//!    via governance + bridge validator quorum;
//! 4. an optimistic fraud-proof challenge window (`challenge_blob`) with
//!    challenger bond escrow and disperser slashing when a disperser posts an
//!    unretrievable blob commitment.

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype,
    crypto::bls12_381::{Bls12_381, G1Affine, G2Affine},
    symbol_short, token, Address, Bytes, BytesN, Env, Vec,
};

/// EigenDA's stake-weighted quorum threshold, in percent.
pub const QUORUM_THRESHOLD_PERCENT: u128 = 80;
pub const DOMAIN: &[u8] = b"TESSERA-EIGENDA-DA-PROOF-V1";
pub const OPERATOR_SET_DOMAIN: &[u8] = b"TESSERA-EIGENDA-OPERATOR-SET-V1";
pub const BLOB_LEAF_DOMAIN: &[u8] = b"TESSERA-EIGENDA-BLOB-LEAF-V1";

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DaError {
    InvalidQuorum = 1,
    InvalidSignature = 2,
    InvalidProof = 3,
    AlreadyInitialized = 4,
    NotInitialized = 5,
    Unauthorized = 6,
    EpochNotFound = 7,
    InvalidEpoch = 8,
    OperatorSetMismatch = 9,
    CommitmentNotFound = 10,
    CommitmentAlreadyExists = 11,
    ChallengeWindowClosed = 12,
    ChallengeWindowOpen = 13,
    AlreadyChallenged = 14,
    InvalidChallenge = 15,
    InsufficientBond = 16,
    InvalidConfig = 17,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Config,
    CurrentEpoch,
    Epoch(u64),
    Commitment(BytesN<32>),
}

/// Governance, bridge validator quorum, and challenge-window parameters.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierConfig {
    pub governance: Address,
    pub bridge_validators: Vec<Address>,
    pub bridge_quorum: u32,
    pub bond_token: Address,
    pub disperser_bond: i128,
    pub challenger_bond: i128,
    pub challenge_window_ledgers: u32,
}

/// Epoch-indexed commitment to the active EigenDA BLS operator set.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorSetEpoch {
    pub epoch: u64,
    /// SHA-256 commitment over the ordered `(operator_pubkeys, stake_weights)` set.
    pub operator_set_hash: BytesN<32>,
    pub operator_count: u32,
    pub total_stake: u128,
    pub activation_ledger: u32,
    pub updated_by_governance: Address,
    pub bridge_approvals: u32,
}

/// Lifecycle state of an optimistic DA blob commitment.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CommitmentStatus {
    Pending,
    Finalized,
    Slashed,
}

/// Optimistic DA blob commitment subject to fraud-proof challenges.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobCommitment {
    pub batch_header_hash: BytesN<32>,
    pub epoch: u64,
    pub disperser: Address,
    pub mmr_root: BytesN<32>,
    pub merkle_root: BytesN<32>,
    pub disperser_bond: i128,
    pub submitted_ledger: u32,
    pub challenge_deadline: u32,
    pub status: CommitmentStatus,
}

/// Fraud proof demonstrating that a committed blob is unretrievable / absent
/// from the committed Merkle root.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NonInclusionProof {
    /// Expected blob header bytes that should have been committed.
    pub blob_header: Bytes,
    /// Sorted-pair Merkle sibling path from `observed_leaf` to `commitment.merkle_root`.
    pub merkle_siblings: Vec<BytesN<32>>,
    /// Actual leaf present at the committed position (e.g. zero hash for missing blob).
    pub observed_leaf: BytesN<32>,
}

/// Result returned when a fraud challenge succeeds and slashes the disperser.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChallengeOutcome {
    pub batch_header_hash: BytesN<32>,
    pub challenger: Address,
    pub slashed_disperser: Address,
    pub slash_reward: i128,
    pub bond_returned: i128,
}

/// Retrieval proof emitted by the indexer and verified on-chain.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaProof {
    /// Aggregate BLS signature in G1 (uncompressed, 96 bytes).
    pub aggregate_signature: BytesN<96>,
    /// Operator public keys in G2 (uncompressed, 192 bytes each).
    pub operator_pubkeys: Vec<BytesN<192>>,
    /// Operator stake weights, aligned with `operator_pubkeys`.
    pub stake_weights: Vec<u64>,
    /// Indices into `operator_pubkeys` of the operators who signed.
    pub signer_bitmap: Vec<u32>,
    /// MMR root committed by this DA blob.
    pub mmr_root: BytesN<32>,
}

#[contract]
pub struct DaVerifierContract;

#[contractimpl]
impl DaVerifierContract {
    /// Configure governance authority, bridge validator quorum, bond token,
    /// and optimistic challenge window parameters.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize(
        env: Env,
        governance: Address,
        bridge_validators: Vec<Address>,
        bridge_quorum: u32,
        bond_token: Address,
        disperser_bond: i128,
        challenger_bond: i128,
        challenge_window_ledgers: u32,
    ) -> Result<(), DaError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(DaError::AlreadyInitialized);
        }
        governance.require_auth();
        if bridge_validators.is_empty()
            || bridge_quorum == 0
            || bridge_quorum > bridge_validators.len()
            || disperser_bond <= 0
            || challenger_bond <= 0
            || challenge_window_ledgers == 0
        {
            return Err(DaError::InvalidConfig);
        }
        // Reject duplicate bridge validators.
        let mut seen: Vec<Address> = Vec::new(&env);
        for v in bridge_validators.iter() {
            if seen.contains(&v) {
                return Err(DaError::InvalidConfig);
            }
            seen.push_back(v);
        }

        let cfg = VerifierConfig {
            governance,
            bridge_validators,
            bridge_quorum,
            bond_token,
            disperser_bond,
            challenger_bond,
            challenge_window_ledgers,
        };
        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().set(&DataKey::CurrentEpoch, &0u64);
        Ok(())
    }

    /// Rotate the active EigenDA BLS operator set to `epoch` (`current_epoch + 1`).
    ///
    /// Requires authorization from both the configured `governance` contract
    /// and at least `bridge_quorum` distinct registered `bridge_validators`.
    pub fn rotate_operator_set(
        env: Env,
        governance: Address,
        bridge_signers: Vec<Address>,
        epoch: u64,
        operator_pubkeys: Vec<BytesN<192>>,
        stake_weights: Vec<u64>,
    ) -> Result<OperatorSetEpoch, DaError> {
        let cfg = Self::load_config(&env)?;
        governance.require_auth();
        if governance != cfg.governance {
            return Err(DaError::Unauthorized);
        }

        // Verify bridge validator quorum.
        let mut verified_signers: Vec<Address> = Vec::new(&env);
        for signer in bridge_signers.iter() {
            if !cfg.bridge_validators.contains(&signer) {
                return Err(DaError::Unauthorized);
            }
            if verified_signers.contains(&signer) {
                return Err(DaError::InvalidQuorum);
            }
            signer.require_auth();
            verified_signers.push_back(signer);
        }
        if verified_signers.len() < cfg.bridge_quorum {
            return Err(DaError::InvalidQuorum);
        }

        let current_epoch: u64 = env
            .storage()
            .instance()
            .get(&DataKey::CurrentEpoch)
            .unwrap_or(0);
        if epoch == 0 || epoch != current_epoch.saturating_add(1) {
            return Err(DaError::InvalidEpoch);
        }

        let operators = operator_pubkeys.len();
        if operators == 0 || operators != stake_weights.len() {
            return Err(DaError::InvalidProof);
        }

        let mut total_stake: u128 = 0;
        for i in 0..operators {
            let pk = G2Affine::from_bytes(operator_pubkeys.get(i).unwrap());
            if !pk.is_in_subgroup() {
                return Err(DaError::InvalidSignature);
            }
            total_stake = total_stake
                .checked_add(stake_weights.get(i).unwrap() as u128)
                .ok_or(DaError::InvalidProof)?;
        }
        if total_stake == 0 {
            return Err(DaError::InvalidQuorum);
        }

        let operator_set_hash =
            compute_operator_set_hash(&env, &operator_pubkeys, &stake_weights);
        let record = OperatorSetEpoch {
            epoch,
            operator_set_hash,
            operator_count: operators,
            total_stake,
            activation_ledger: env.ledger().sequence(),
            updated_by_governance: governance,
            bridge_approvals: verified_signers.len(),
        };

        env.storage()
            .persistent()
            .set(&DataKey::Epoch(epoch), &record);
        env.storage().instance().set(&DataKey::CurrentEpoch, &epoch);
        env.events()
            .publish((symbol_short!("ep_rot"), epoch), record.clone());
        Ok(record)
    }

    pub fn current_epoch(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::CurrentEpoch)
            .unwrap_or(0)
    }

    pub fn get_operator_epoch(env: Env, epoch: u64) -> Result<OperatorSetEpoch, DaError> {
        env.storage()
            .persistent()
            .get(&DataKey::Epoch(epoch))
            .ok_or(DaError::EpochNotFound)
    }

    /// Verify an EigenDA proof. Returns `Ok(())` only for a valid, quorate
    /// proof; any malformed input fails closed.
    pub fn verify_da_proof(env: Env, blob_header: Bytes, proof: DaProof) -> Result<(), DaError> {
        verify(&env, &blob_header, &proof)
    }

    /// Verify an EigenDA proof against a specific epoch's committed BLS
    /// operator public key set.
    pub fn verify_da_proof_for_epoch(
        env: Env,
        epoch: u64,
        blob_header: Bytes,
        proof: DaProof,
    ) -> Result<(), DaError> {
        let ep: OperatorSetEpoch = env
            .storage()
            .persistent()
            .get(&DataKey::Epoch(epoch))
            .ok_or(DaError::EpochNotFound)?;
        let actual_hash =
            compute_operator_set_hash(&env, &proof.operator_pubkeys, &proof.stake_weights);
        if actual_hash != ep.operator_set_hash {
            return Err(DaError::OperatorSetMismatch);
        }
        verify(&env, &blob_header, &proof)
    }

    /// Post an optimistic blob commitment backed by a disperser bond and an
    /// epoch-verified BLS aggregate proof, opening the challenge window.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_blob_commitment(
        env: Env,
        disperser: Address,
        epoch: u64,
        batch_header_hash: BytesN<32>,
        blob_header: Bytes,
        merkle_root: BytesN<32>,
        proof: DaProof,
    ) -> Result<BlobCommitment, DaError> {
        let cfg = Self::load_config(&env)?;
        disperser.require_auth();

        let key = DataKey::Commitment(batch_header_hash.clone());
        if env.storage().persistent().has(&key) {
            return Err(DaError::CommitmentAlreadyExists);
        }

        // Verify the aggregate BLS proof against the epoch's operator set.
        Self::verify_da_proof_for_epoch(env.clone(), epoch, blob_header, proof.clone())?;

        // Escrow disperser bond.
        let tok = token::Client::new(&env, &cfg.bond_token);
        tok.transfer(
            &disperser,
            &env.current_contract_address(),
            &cfg.disperser_bond,
        );

        let now = env.ledger().sequence();
        let deadline = now
            .checked_add(cfg.challenge_window_ledgers)
            .ok_or(DaError::InvalidConfig)?;

        let commitment = BlobCommitment {
            batch_header_hash: batch_header_hash.clone(),
            epoch,
            disperser: disperser.clone(),
            mmr_root: proof.mmr_root,
            merkle_root,
            disperser_bond: cfg.disperser_bond,
            submitted_ledger: now,
            challenge_deadline: deadline,
            status: CommitmentStatus::Pending,
        };
        env.storage().persistent().set(&key, &commitment);
        env.events().publish(
            (symbol_short!("dacommit"), batch_header_hash),
            (epoch, disperser, deadline),
        );
        Ok(commitment)
    }

    /// Challenge an optimistic blob commitment within its challenge window by
    /// posting a challenger bond and submitting a `NonInclusionProof` proving
    /// that the committed blob is unretrievable / absent from `merkle_root`.
    ///
    /// On a valid fraud proof, the disperser's bond is slashed and awarded to
    /// the challenger alongside the challenger's returned bond.
    pub fn challenge_blob(
        env: Env,
        challenger: Address,
        batch_header_hash: BytesN<32>,
        non_inclusion_proof: NonInclusionProof,
    ) -> Result<ChallengeOutcome, DaError> {
        let cfg = Self::load_config(&env)?;
        challenger.require_auth();

        let key = DataKey::Commitment(batch_header_hash.clone());
        let mut commitment: BlobCommitment = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(DaError::CommitmentNotFound)?;

        if commitment.status != CommitmentStatus::Pending {
            return Err(DaError::AlreadyChallenged);
        }
        if env.ledger().sequence() > commitment.challenge_deadline {
            return Err(DaError::ChallengeWindowClosed);
        }

        // Escrow challenger bond before verifying the fraud proof.
        let tok = token::Client::new(&env, &cfg.bond_token);
        let me = env.current_contract_address();
        tok.transfer(&challenger, &me, &cfg.challenger_bond);

        // Verify non-inclusion:
        // 1. Compute expected leaf for (blob_header, mmr_root).
        // 2. Fold observed_leaf up via sorted-pair SHA-256 to commitment.merkle_root.
        // 3. Valid fraud proof iff observed_leaf != expected_leaf AND folded root == merkle_root.
        let expected_leaf =
            compute_blob_leaf(&env, &non_inclusion_proof.blob_header, &commitment.mmr_root);
        let folded_root = fold_merkle_path(
            &env,
            &non_inclusion_proof.observed_leaf,
            &non_inclusion_proof.merkle_siblings,
        );

        if folded_root != commitment.merkle_root
            || non_inclusion_proof.observed_leaf == expected_leaf
        {
            return Err(DaError::InvalidChallenge);
        }

        // Fraud proved: slash disperser bond and pay reward + return challenger bond.
        commitment.status = CommitmentStatus::Slashed;
        env.storage().persistent().set(&key, &commitment);

        let total_payout = cfg
            .challenger_bond
            .checked_add(commitment.disperser_bond)
            .ok_or(DaError::InvalidConfig)?;
        tok.transfer(&me, &challenger, &total_payout);

        let outcome = ChallengeOutcome {
            batch_header_hash: batch_header_hash.clone(),
            challenger: challenger.clone(),
            slashed_disperser: commitment.disperser,
            slash_reward: commitment.disperser_bond,
            bond_returned: cfg.challenger_bond,
        };
        env.events().publish(
            (symbol_short!("daslash"), batch_header_hash),
            outcome.clone(),
        );
        Ok(outcome)
    }

    /// Finalize an unchallenged blob commitment once its challenge window has
    /// elapsed, releasing the disperser's escrowed bond.
    pub fn finalize_commitment(
        env: Env,
        batch_header_hash: BytesN<32>,
    ) -> Result<BlobCommitment, DaError> {
        let cfg = Self::load_config(&env)?;
        let key = DataKey::Commitment(batch_header_hash.clone());
        let mut commitment: BlobCommitment = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(DaError::CommitmentNotFound)?;

        if commitment.status != CommitmentStatus::Pending {
            return Err(DaError::AlreadyChallenged);
        }
        if env.ledger().sequence() <= commitment.challenge_deadline {
            return Err(DaError::ChallengeWindowOpen);
        }

        commitment.status = CommitmentStatus::Finalized;
        env.storage().persistent().set(&key, &commitment);

        let tok = token::Client::new(&env, &cfg.bond_token);
        tok.transfer(
            &env.current_contract_address(),
            &commitment.disperser,
            &commitment.disperser_bond,
        );

        env.events().publish(
            (symbol_short!("dafinal"), batch_header_hash),
            commitment.epoch,
        );
        Ok(commitment)
    }

    pub fn get_commitment(
        env: Env,
        batch_header_hash: BytesN<32>,
    ) -> Result<BlobCommitment, DaError> {
        env.storage()
            .persistent()
            .get(&DataKey::Commitment(batch_header_hash))
            .ok_or(DaError::CommitmentNotFound)
    }

    fn load_config(env: &Env) -> Result<VerifierConfig, DaError> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(DaError::NotInitialized)
    }
}

/// Deterministic SHA-256 commitment over an ordered BLS operator public key
/// set and their stake weights.
pub fn compute_operator_set_hash(
    env: &Env,
    operator_pubkeys: &Vec<BytesN<192>>,
    stake_weights: &Vec<u64>,
) -> BytesN<32> {
    let mut buf = Bytes::new(env);
    buf.append(&Bytes::from_slice(env, OPERATOR_SET_DOMAIN));
    buf.append(&Bytes::from_array(
        env,
        &operator_pubkeys.len().to_be_bytes(),
    ));
    for i in 0..operator_pubkeys.len() {
        let pk = operator_pubkeys.get(i).unwrap();
        let w = stake_weights.get(i).unwrap_or(0);
        buf.append(&Bytes::from(pk));
        buf.append(&Bytes::from_array(env, &w.to_be_bytes()));
    }
    env.crypto().sha256(&buf).into()
}

/// Canonical blob leaf hash for non-inclusion fraud proofs.
pub fn compute_blob_leaf(env: &Env, blob_header: &Bytes, mmr_root: &BytesN<32>) -> BytesN<32> {
    let mut buf = Bytes::new(env);
    buf.append(&Bytes::from_slice(env, BLOB_LEAF_DOMAIN));
    buf.append(blob_header);
    buf.append(&Bytes::from_array(env, &mmr_root.to_array()));
    env.crypto().sha256(&buf).into()
}

/// Fold a sorted-pair SHA-256 Merkle path from `leaf` to its root.
pub fn fold_merkle_path(
    env: &Env,
    leaf: &BytesN<32>,
    siblings: &Vec<BytesN<32>>,
) -> BytesN<32> {
    let mut cur = leaf.clone();
    for sib in siblings.iter() {
        let (lo, hi) = if cur.to_array() <= sib.to_array() {
            (cur, sib)
        } else {
            (sib, cur)
        };
        let mut combined = Bytes::new(env);
        combined.append(&Bytes::from(lo));
        combined.append(&Bytes::from(hi));
        cur = env.crypto().sha256(&combined).into();
    }
    cur
}

/// The verification logic, shared by the contract and its unit tests.
pub fn verify(env: &Env, blob_header: &Bytes, proof: &DaProof) -> Result<(), DaError> {
    let operators = proof.operator_pubkeys.len();
    if operators == 0 || operators != proof.stake_weights.len() || proof.signer_bitmap.is_empty() {
        return Err(DaError::InvalidProof);
    }

    // Stake-weighted quorum: selected_stake / total_stake >= 80%.
    let mut total_stake: u128 = 0;
    for index in 0..operators {
        total_stake = total_stake
            .checked_add(proof.stake_weights.get(index).unwrap_or(0) as u128)
            .ok_or(DaError::InvalidProof)?;
    }
    if total_stake == 0 {
        return Err(DaError::InvalidQuorum);
    }
    let mut signed_stake: u128 = 0;
    let mut seen: Vec<u32> = Vec::new(env);
    for operator in proof.signer_bitmap.iter() {
        let index = operator as u32;
        if index >= operators || seen.contains(&index) {
            // A duplicate index would let one operator sign twice and inflate
            // its stake share to pass the quorum.
            return Err(DaError::InvalidProof);
        }
        seen.push_back(index);
        signed_stake = signed_stake
            .checked_add(proof.stake_weights.get(index).unwrap_or(0) as u128)
            .ok_or(DaError::InvalidProof)?;
    }
    if signed_stake
        .checked_mul(100)
        .ok_or(DaError::InvalidQuorum)?
        < total_stake
            .checked_mul(QUORUM_THRESHOLD_PERCENT)
            .ok_or(DaError::InvalidQuorum)?
    {
        return Err(DaError::InvalidQuorum);
    }

    let bls: Bls12_381 = env.crypto().bls12_381();
    let dst = Bytes::from_slice(env, DOMAIN);

    // Domain-separate the message with the blob header AND the MMR root so a
    // proof cannot be replayed against a different checkpoint.
    let mut message = Bytes::new(env);
    message.append(&dst);
    message.append(blob_header);
    message.append(&Bytes::from_array(env, &proof.mmr_root.to_array()));
    let digest = env.crypto().sha256(&message);
    let hashed_message = bls.hash_to_g1(&Bytes::from(digest), &dst);

    // The scheme's generators are derived deterministically from the domain,
    // so no trusted setup and no hard-coded curve constants are required.
    let g1_generator = bls.hash_to_g1(&Bytes::from_slice(env, b"TESSERA-DA-G1"), &dst);
    let g2_generator = bls.hash_to_g2(&Bytes::from_slice(env, b"TESSERA-DA-G2"), &dst);

    let signature = G1Affine::from_bytes(proof.aggregate_signature.clone());
    if !signature.is_in_subgroup() || !g1_generator.is_in_subgroup() {
        return Err(DaError::InvalidSignature);
    }

    // Aggregate the public keys of the operators that actually signed.
    let mut infinity = [0u8; 192];
    infinity[0] = 0x40; // BLS12-381 infinity flag, uncompressed encoding.
    let mut aggregate_key = G2Affine::from_bytes(BytesN::from_array(env, &infinity));
    for operator in proof.signer_bitmap.iter() {
        let key = G2Affine::from_bytes(proof.operator_pubkeys.get(operator as u32).unwrap());
        if !key.is_in_subgroup() {
            return Err(DaError::InvalidSignature);
        }
        aggregate_key = aggregate_key
            .checked_add(&key)
            .ok_or(DaError::InvalidSignature)?;
    }

    // e(sig, g2) * e(H(m), -agg_pk) == 1  <=>  e(sig, g2) == e(H(m), agg_pk)
    let pairing = bls.pairing_check(
        Vec::from_array(env, [signature, hashed_message]),
        Vec::from_array(env, [g2_generator, -aggregate_key]),
    );
    if pairing {
        Ok(())
    } else {
        Err(DaError::InvalidSignature)
    }
}

#[cfg(test)]
mod test;
