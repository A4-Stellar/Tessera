//! Threshold Regulator View-Key Coordination for Confidential Token Auditing
//!
//! Coordinates `t-of-n` Shamir/Pedersen-VSS key shares among independent
//! regulators / transfer agents so that no single regulator or operator can
//! unilaterally decrypt confidential holder balances or transfer amounts.
//!
//! Each regulator `i` holds a secret view-key share `x_i` with public commitment
//! `Y_i = x_i * G`. Given an additive ElGamal ciphertext `(c1 = k*G, c2 = v*G + k*Y)`
//! under the combined regulator public key `Y = x * G`, regulator `i` produces:
//! - Partial decryption `D_i = x_i * c1`
//! - A non-interactive Chaum-Pedersen DLEQ proof that `log_G(Y_i) == log_{c1}(D_i)`
//!
//! Any `t` valid partial decryptions combine via Lagrange interpolation to
//! recover `x * c1` and `M = c2 - x * c1 = v * G`.

use std::collections::HashMap;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::crypto::dkg::DistributedKeyGenerator;
use crate::crypto::lagrange::compute_lagrange_coefficient;
use crate::types::{KeyShare, MpcError, NodeId, ThresholdConfig};

const DLEQ_DOMAIN: &[u8] = b"TESSERA-MPC-VIEWKEY-DLEQ-V1";

/// Additive ElGamal ciphertext `(c1, c2)` under the regulator threshold view key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditElGamalCiphertext {
    pub c1: [u8; 32],
    pub c2: [u8; 32],
}

/// Regulator partial decryption share accompanied by a Chaum-Pedersen DLEQ proof.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartialDecryptionShare {
    pub node_id: NodeId,
    pub partial_point: [u8; 32],
    pub dleq_challenge: [u8; 32],
    pub dleq_response: [u8; 32],
}

/// Coordinated threshold view-key set for `t-of-n` regulator auditing.
#[derive(Clone, Debug)]
pub struct ThresholdViewKeySet {
    pub config: ThresholdConfig,
    pub master_public_key: EdwardsPoint,
    pub shares: Vec<KeyShare>,
}

impl ThresholdViewKeySet {
    /// Run Pedersen VSS DKG to generate a `t-of-n` regulator view-key set.
    pub fn generate(threshold: usize, total_nodes: usize) -> Result<Self, MpcError> {
        let config = ThresholdConfig::new(threshold, total_nodes)?;
        let (master_public_key, shares) =
            DistributedKeyGenerator::generate_t_of_n(config.threshold, config.total_nodes);
        Ok(Self {
            config,
            master_public_key,
            shares,
        })
    }

    /// Map of `node_id -> public_key_share` for verifying partial decryptions.
    pub fn public_shares(&self) -> HashMap<NodeId, EdwardsPoint> {
        self.shares
            .iter()
            .map(|s| (s.node_id, s.public_key))
            .collect()
    }
}

/// Encrypt a transfer/balance amount `v` under the regulator threshold public key.
pub fn encrypt_audit_amount(
    master_public_key: &EdwardsPoint,
    amount: u64,
) -> AuditElGamalCiphertext {
    let mut rng = OsRng;
    let k = Scalar::random(&mut rng);
    let c1 = &k * &ED25519_BASEPOINT_POINT;
    let v_scalar = Scalar::from(amount);
    let c2 = &v_scalar * &ED25519_BASEPOINT_POINT + &k * master_public_key;
    AuditElGamalCiphertext {
        c1: c1.compress().to_bytes(),
        c2: c2.compress().to_bytes(),
    }
}

fn dleq_challenge(
    pub_share: &EdwardsPoint,
    c1: &EdwardsPoint,
    partial: &EdwardsPoint,
    a1: &EdwardsPoint,
    a2: &EdwardsPoint,
) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(DLEQ_DOMAIN);
    hasher.update(ED25519_BASEPOINT_POINT.compress().as_bytes());
    hasher.update(pub_share.compress().as_bytes());
    hasher.update(c1.compress().as_bytes());
    hasher.update(partial.compress().as_bytes());
    hasher.update(a1.compress().as_bytes());
    hasher.update(a2.compress().as_bytes());
    Scalar::from_hash(hasher)
}

/// Compute a regulator's partial decryption share `D_i = x_i * c1` and its DLEQ proof.
pub fn compute_partial_decryption(
    share: &KeyShare,
    ciphertext: &AuditElGamalCiphertext,
) -> Result<PartialDecryptionShare, MpcError> {
    let c1 = CompressedEdwardsY(ciphertext.c1)
        .decompress()
        .ok_or(MpcError::InvalidKeyShare)?;

    let partial = &share.secret_share * &c1;

    // Chaum-Pedersen DLEQ proof: log_G(Y_i) == log_{c1}(D_i)
    let mut rng = OsRng;
    let w = Scalar::random(&mut rng);
    let a1 = &w * &ED25519_BASEPOINT_POINT;
    let a2 = &w * &c1;
    let e = dleq_challenge(&share.public_key, &c1, &partial, &a1, &a2);
    let z = w + e * share.secret_share;

    Ok(PartialDecryptionShare {
        node_id: share.node_id,
        partial_point: partial.compress().to_bytes(),
        dleq_challenge: e.to_bytes(),
        dleq_response: z.to_bytes(),
    })
}

/// Verify a regulator's partial decryption share against its public key commitment.
pub fn verify_partial_decryption(
    public_share: &EdwardsPoint,
    ciphertext: &AuditElGamalCiphertext,
    partial: &PartialDecryptionShare,
) -> Result<(), MpcError> {
    let c1 = CompressedEdwardsY(ciphertext.c1)
        .decompress()
        .ok_or(MpcError::InvalidPartialSignature(partial.node_id))?;
    let d_i = CompressedEdwardsY(partial.partial_point)
        .decompress()
        .ok_or(MpcError::InvalidPartialSignature(partial.node_id))?;

    let e = Option::<Scalar>::from(Scalar::from_canonical_bytes(partial.dleq_challenge))
        .ok_or(MpcError::InvalidPartialSignature(partial.node_id))?;
    let z = Option::<Scalar>::from(Scalar::from_canonical_bytes(partial.dleq_response))
        .ok_or(MpcError::InvalidPartialSignature(partial.node_id))?;

    let a1 = &z * &ED25519_BASEPOINT_POINT - &e * public_share;
    let a2 = &z * &c1 - &e * &d_i;
    let expected_e = dleq_challenge(public_share, &c1, &d_i, &a1, &a2);

    if expected_e != e {
        return Err(MpcError::InvalidPartialSignature(partial.node_id));
    }
    Ok(())
}

/// Combine at least `threshold` verified partial decryptions via Lagrange
/// interpolation to recover the plaintext amount in `[0, max_amount]`.
pub fn threshold_decrypt_amount(
    threshold: usize,
    ciphertext: &AuditElGamalCiphertext,
    partials: &[PartialDecryptionShare],
    public_shares: &HashMap<NodeId, EdwardsPoint>,
    max_amount: u64,
) -> Result<Option<u64>, MpcError> {
    if partials.len() < threshold {
        return Err(MpcError::InsufficientSigners {
            threshold,
            actual: partials.len(),
        });
    }

    let c2 = CompressedEdwardsY(ciphertext.c2)
        .decompress()
        .ok_or(MpcError::InvalidKeyShare)?;

    let subset: Vec<NodeId> = partials.iter().map(|p| p.node_id).collect();
    let mut combined_d = EdwardsPoint::default();

    for p in partials {
        let pub_share = public_shares
            .get(&p.node_id)
            .ok_or(MpcError::NodeNotFound(p.node_id))?;
        verify_partial_decryption(pub_share, ciphertext, p)?;

        let d_i = CompressedEdwardsY(p.partial_point)
            .decompress()
            .ok_or(MpcError::InvalidPartialSignature(p.node_id))?;
        let lambda = compute_lagrange_coefficient(p.node_id, &subset);
        combined_d += &d_i * lambda;
    }

    let target = c2 - combined_d;
    let mut acc = EdwardsPoint::default();
    for v in 0..=max_amount {
        if acc == target {
            return Ok(Some(v));
        }
        acc += ED25519_BASEPOINT_POINT;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threshold_view_key_2_of_3_decryption_roundtrip() {
        let vk_set = ThresholdViewKeySet::generate(2, 3).unwrap();
        let pub_shares = vk_set.public_shares();
        let ct = encrypt_audit_amount(&vk_set.master_public_key, 4_250);

        let p1 = compute_partial_decryption(&vk_set.shares[0], &ct).unwrap();
        let p2 = compute_partial_decryption(&vk_set.shares[1], &ct).unwrap();
        let p3 = compute_partial_decryption(&vk_set.shares[2], &ct).unwrap();

        // Any 2-of-3 regulator subset recovers the exact amount.
        assert_eq!(
            threshold_decrypt_amount(2, &ct, &[p1.clone(), p2.clone()], &pub_shares, 10_000)
                .unwrap(),
            Some(4_250)
        );
        assert_eq!(
            threshold_decrypt_amount(2, &ct, &[p2, p3.clone()], &pub_shares, 10_000).unwrap(),
            Some(4_250)
        );
        assert_eq!(
            threshold_decrypt_amount(2, &ct, &[p1.clone(), p3], &pub_shares, 10_000).unwrap(),
            Some(4_250)
        );

        // Single regulator cannot unilaterally decrypt.
        let err = threshold_decrypt_amount(2, &ct, &[p1], &pub_shares, 10_000).unwrap_err();
        assert_eq!(
            err,
            MpcError::InsufficientSigners {
                threshold: 2,
                actual: 1
            }
        );
    }

    #[test]
    fn test_threshold_view_key_rejects_tampered_partial_decryption() {
        let vk_set = ThresholdViewKeySet::generate(2, 3).unwrap();
        let pub_shares = vk_set.public_shares();
        let ct = encrypt_audit_amount(&vk_set.master_public_key, 100);

        let p1 = compute_partial_decryption(&vk_set.shares[0], &ct).unwrap();
        let mut p2 = compute_partial_decryption(&vk_set.shares[1], &ct).unwrap();
        // Tamper with regulator 2's partial decryption response.
        p2.dleq_response[0] ^= 0x01;

        let err = threshold_decrypt_amount(2, &ct, &[p1, p2], &pub_shares, 1_000).unwrap_err();
        assert_eq!(err, MpcError::InvalidPartialSignature(2));
    }
}
