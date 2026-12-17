use core::ops::Mul;

use soroban_sdk::{
    crypto::bls12_381::{Bls12_381, Fr, G1Affine, G2Affine},
    Bytes, BytesN, Env, Vec,
};

use super::{verify, DaError, DaProof, DaVerifierContract, DaVerifierContractClient, DOMAIN};

fn generators(env: &Env) -> (G1Affine, G2Affine) {
    let bls: Bls12_381 = env.crypto().bls12_381();
    let dst = Bytes::from_slice(env, DOMAIN);
    (
        bls.hash_to_g1(&Bytes::from_slice(env, b"TESSERA-DA-G1"), &dst),
        bls.hash_to_g2(&Bytes::from_slice(env, b"TESSERA-DA-G2"), &dst),
    )
}

fn hash_message(env: &Env, header: &Bytes, mmr_root: &BytesN<32>) -> G1Affine {
    let bls: Bls12_381 = env.crypto().bls12_381();
    let dst = Bytes::from_slice(env, DOMAIN);
    let mut message = Bytes::new(env);
    message.append(&dst);
    message.append(header);
    message.append(&Bytes::from_array(env, &mmr_root.to_array()));
    bls.hash_to_g1(&Bytes::from(env.crypto().sha256(&message)), &dst)
}

fn proof_for(env: &Env, header: &Bytes, mmr_root: &BytesN<32>, sk: &Fr) -> DaProof {
    let (_, g2) = generators(env);
    let signature = hash_message(env, header, mmr_root).mul(sk.clone());
    let public_key = g2.mul(sk.clone());
    DaProof {
        aggregate_signature: signature.to_bytes(),
        operator_pubkeys: Vec::from_array(env, [public_key.to_bytes()]),
        stake_weights: Vec::from_array(env, [100u64]),
        signer_bitmap: Vec::from_array(env, [0u32]),
        mmr_root: mmr_root.clone(),
    }
}

#[test]
fn verifies_a_valid_aggregate_proof() {
    let env = Env::default();
    let header = Bytes::from_slice(&env, b"batch-header-hash");
    let mmr_root = BytesN::from_array(&env, &[9u8; 32]);
    let sk = Fr::from_bytes(BytesN::from_array(&env, &[1u8; 32]));
    let proof = proof_for(&env, &header, &mmr_root, &sk);

    assert_eq!(verify(&env, &header, &proof), Ok(()));

    // Also exercise the exported contract function through its client.
    let id = env.register(DaVerifierContract, ());
    let client = DaVerifierContractClient::new(&env, &id);
    // The generated client unwraps contract errors into a panic, so a normal
    // return here means the exported function accepted the proof.
    client.verify_da_proof(&header, &proof);
}

#[test]
fn rejects_a_tampered_blob_header() {
    let env = Env::default();
    let header = Bytes::from_slice(&env, b"batch-header-hash");
    let mmr_root = BytesN::from_array(&env, &[9u8; 32]);
    let sk = Fr::from_bytes(BytesN::from_array(&env, &[1u8; 32]));
    let proof = proof_for(&env, &header, &mmr_root, &sk);

    let tampered = Bytes::from_slice(&env, b"batch-header-HASH");
    assert_eq!(
        verify(&env, &tampered, &proof),
        Err(DaError::InvalidSignature)
    );
}

#[test]
fn rejects_a_tampered_mmr_root() {
    let env = Env::default();
    let header = Bytes::from_slice(&env, b"batch-header-hash");
    let mmr_root = BytesN::from_array(&env, &[9u8; 32]);
    let sk = Fr::from_bytes(BytesN::from_array(&env, &[1u8; 32]));
    let proof = proof_for(&env, &header, &mmr_root, &sk);

    let other_root = BytesN::from_array(&env, &[8u8; 32]);
    assert_eq!(
        verify(&env, &header, &proof_with_root(&proof, other_root)),
        Err(DaError::InvalidSignature)
    );
}

fn proof_with_root(proof: &DaProof, mmr_root: BytesN<32>) -> DaProof {
    DaProof {
        aggregate_signature: proof.aggregate_signature.clone(),
        operator_pubkeys: proof.operator_pubkeys.clone(),
        stake_weights: proof.stake_weights.clone(),
        signer_bitmap: proof.signer_bitmap.clone(),
        mmr_root,
    }
}

#[test]
fn rejects_quorum_below_80_percent() {
    let env = Env::default();
    let header = Bytes::from_slice(&env, b"batch-header-hash");
    let mmr_root = BytesN::from_array(&env, &[9u8; 32]);
    let sk = Fr::from_bytes(BytesN::from_array(&env, &[1u8; 32]));
    let mut proof = proof_for(&env, &header, &mmr_root, &sk);

    // Add a non-signing operator with enough stake to drop participation to
    // 100 / 134 (~74.6%), below the required 80%.
    let (_, g2) = generators(&env);
    let other_pk = g2.mul(Fr::from_bytes(BytesN::from_array(&env, &[2u8; 32])));
    proof.operator_pubkeys.push_back(other_pk.to_bytes());
    proof.stake_weights.push_back(34);

    assert_eq!(verify(&env, &header, &proof), Err(DaError::InvalidQuorum));
}

#[test]
fn rejects_malformed_proofs_closed() {
    let env = Env::default();
    let header = Bytes::from_slice(&env, b"batch-header-hash");
    let mmr_root = BytesN::from_array(&env, &[9u8; 32]);
    let sk = Fr::from_bytes(BytesN::from_array(&env, &[1u8; 32]));
    let mut proof = proof_for(&env, &header, &mmr_root, &sk);

    proof.signer_bitmap = Vec::from_array(&env, [5u32]); // out of range
    assert_eq!(verify(&env, &header, &proof), Err(DaError::InvalidProof));

    let mut proof = proof_for(&env, &header, &mmr_root, &sk);
    proof.signer_bitmap = Vec::from_array(&env, [0u32, 0u32]); // same operator twice
    assert_eq!(verify(&env, &header, &proof), Err(DaError::InvalidProof));

    let mut proof = proof_for(&env, &header, &mmr_root, &sk);
    proof.stake_weights = Vec::from_array(&env, [0u64]);
    assert_eq!(verify(&env, &header, &proof), Err(DaError::InvalidQuorum));
}

#[test]
fn epoch_rotation_and_boundary_transitions() {
    use soroban_sdk::{testutils::Address as _, Address};

    let env = Env::default();
    env.mock_all_auths();

    let gov = Address::generate(&env);
    let b1 = Address::generate(&env);
    let b2 = Address::generate(&env);
    let b3 = Address::generate(&env);
    let issuer = Address::generate(&env);
    let bond_token = env.register_stellar_asset_contract_v2(issuer).address();

    let id = env.register(DaVerifierContract, ());
    let client = DaVerifierContractClient::new(&env, &id);
    client.initialize(
        &gov,
        &Vec::from_array(&env, [b1.clone(), b2.clone(), b3.clone()]),
        &2,
        &bond_token,
        &1_000,
        &500,
        &100,
    );

    let header = Bytes::from_slice(&env, b"epoch-blob-header");
    let mmr_root = BytesN::from_array(&env, &[0x11u8; 32]);
    let sk1 = Fr::from_bytes(BytesN::from_array(&env, &[3u8; 32]));
    let sk2 = Fr::from_bytes(BytesN::from_array(&env, &[4u8; 32]));
    let proof_e1 = proof_for(&env, &header, &mmr_root, &sk1);
    let proof_e2 = proof_for(&env, &header, &mmr_root, &sk2);

    // Insufficient bridge validator quorum (1 < 2) must be rejected.
    assert!(client
        .try_rotate_operator_set(
            &gov,
            &Vec::from_array(&env, [b1.clone()]),
            &1,
            &proof_e1.operator_pubkeys,
            &proof_e1.stake_weights,
        )
        .is_err());

    // Epoch 1 rotation with governance + 2-of-3 bridge validators succeeds.
    let ep1 = client.rotate_operator_set(
        &gov,
        &Vec::from_array(&env, [b1.clone(), b2.clone()]),
        &1,
        &proof_e1.operator_pubkeys,
        &proof_e1.stake_weights,
    );
    assert_eq!(ep1.epoch, 1);
    assert_eq!(ep1.bridge_approvals, 2);
    assert_eq!(client.current_epoch(), 1);
    client.verify_da_proof_for_epoch(&1, &header, &proof_e1);

    // Proof from epoch 2 operators fails against epoch 1 commitment.
    assert!(client
        .try_verify_da_proof_for_epoch(&1, &header, &proof_e2)
        .is_err());

    // Skipping epoch 2 -> epoch 3 must fail.
    assert!(client
        .try_rotate_operator_set(
            &gov,
            &Vec::from_array(&env, [b1.clone(), b3.clone()]),
            &3,
            &proof_e2.operator_pubkeys,
            &proof_e2.stake_weights,
        )
        .is_err());

    // Rotate to epoch 2: epoch 2 proof succeeds, epoch 1 proof fails against epoch 2.
    let ep2 = client.rotate_operator_set(
        &gov,
        &Vec::from_array(&env, [b2.clone(), b3.clone()]),
        &2,
        &proof_e2.operator_pubkeys,
        &proof_e2.stake_weights,
    );
    assert_eq!(ep2.epoch, 2);
    assert_eq!(client.current_epoch(), 2);
    client.verify_da_proof_for_epoch(&2, &header, &proof_e2);
    assert!(client
        .try_verify_da_proof_for_epoch(&2, &header, &proof_e1)
        .is_err());

    // Invalid BLS pairing (epoch 1 signature paired with epoch 2 pubkeys) must fail.
    let mut bad_pairing = proof_e2.clone();
    bad_pairing.aggregate_signature = proof_e1.aggregate_signature.clone();
    assert!(client
        .try_verify_da_proof_for_epoch(&2, &header, &bad_pairing)
        .is_err());
}

#[test]
fn fraud_challenge_slashes_disperser_and_rewards_challenger() {
    use super::{compute_blob_leaf, fold_merkle_path, CommitmentStatus, NonInclusionProof};
    use soroban_sdk::{
        testutils::{Address as _, Ledger as _},
        token::{Client as TokenClient, StellarAssetClient},
        Address,
    };

    let env = Env::default();
    env.mock_all_auths();

    let gov = Address::generate(&env);
    let b1 = Address::generate(&env);
    let b2 = Address::generate(&env);
    let disperser = Address::generate(&env);
    let challenger = Address::generate(&env);
    let issuer = Address::generate(&env);
    let bond_token = env.register_stellar_asset_contract_v2(issuer).address();

    let sac = StellarAssetClient::new(&env, &bond_token);
    let tok = TokenClient::new(&env, &bond_token);
    sac.mint(&disperser, &5_000);
    sac.mint(&challenger, &2_000);

    let id = env.register(DaVerifierContract, ());
    let client = DaVerifierContractClient::new(&env, &id);
    client.initialize(
        &gov,
        &Vec::from_array(&env, [b1.clone(), b2.clone()]),
        &2,
        &bond_token,
        &1_000,
        &500,
        &50,
    );

    let header = Bytes::from_slice(&env, b"unretrievable-blob");
    let mmr_root = BytesN::from_array(&env, &[0x22u8; 32]);
    let sk = Fr::from_bytes(BytesN::from_array(&env, &[7u8; 32]));
    let proof = proof_for(&env, &header, &mmr_root, &sk);

    client.rotate_operator_set(
        &gov,
        &Vec::from_array(&env, [b1.clone(), b2.clone()]),
        &1,
        &proof.operator_pubkeys,
        &proof.stake_weights,
    );

    // Construct a Merkle root where the committed slot actually holds an empty (zero) leaf
    // instead of the expected blob leaf — proving the blob is unretrievable!
    let zero_leaf = BytesN::from_array(&env, &[0u8; 32]);
    let sibling = BytesN::from_array(&env, &[0x55u8; 32]);
    let siblings = Vec::from_array(&env, [sibling.clone()]);
    let merkle_root = fold_merkle_path(&env, &zero_leaf, &siblings);
    let batch_hash = BytesN::from_array(&env, &[0x99u8; 32]);

    let commitment = client.submit_blob_commitment(
        &disperser,
        &1,
        &batch_hash,
        &header,
        &merkle_root,
        &proof,
    );
    assert_eq!(commitment.status, CommitmentStatus::Pending);
    assert_eq!(tok.balance(&disperser), 4_000);

    // An invalid challenge (claiming observed_leaf == expected_leaf) must fail.
    let expected_leaf = compute_blob_leaf(&env, &header, &mmr_root);
    let bad_proof = NonInclusionProof {
        blob_header: header.clone(),
        merkle_siblings: siblings.clone(),
        observed_leaf: expected_leaf,
    };
    assert!(client
        .try_challenge_blob(&challenger, &batch_hash, &bad_proof)
        .is_err());

    // Valid non-inclusion fraud proof succeeds, slashing disperser's 1,000 bond to challenger.
    let valid_fraud = NonInclusionProof {
        blob_header: header.clone(),
        merkle_siblings: siblings,
        observed_leaf: zero_leaf,
    };
    let outcome = client.challenge_blob(&challenger, &batch_hash, &valid_fraud);
    assert_eq!(outcome.slash_reward, 1_000);
    assert_eq!(outcome.bond_returned, 500);
    assert_eq!(tok.balance(&challenger), 3_000); // 2,000 initial + 1,000 slashed reward
    assert_eq!(client.get_commitment(&batch_hash).status, CommitmentStatus::Slashed);

    // A second honest commitment finalizes cleanly after the challenge window.
    let batch_hash_2 = BytesN::from_array(&env, &[0xAAu8; 32]);
    client.submit_blob_commitment(
        &disperser,
        &1,
        &batch_hash_2,
        &header,
        &merkle_root,
        &proof,
    );
    assert_eq!(tok.balance(&disperser), 3_000);
    // Cannot finalize while window is still open.
    assert!(client.try_finalize_commitment(&batch_hash_2).is_err());

    env.ledger().with_mut(|l| l.sequence_number += 51);
    let finalized = client.finalize_commitment(&batch_hash_2);
    assert_eq!(finalized.status, CommitmentStatus::Finalized);
    assert_eq!(tok.balance(&disperser), 4_000); // bond returned
}
