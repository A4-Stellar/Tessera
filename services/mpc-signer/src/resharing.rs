//! Proactive resharing and signer rotation helpers.
use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, edwards::EdwardsPoint, scalar::Scalar};
use rand_core::OsRng;
use crate::{types::{KeyShare, MpcError, NodeId}, crypto::lagrange::compute_lagrange_coefficient};

/// Re-issues shares for a new node set while preserving the group public key.
/// The secret is reconstructed only inside this operation and is never returned.
pub fn rotate_signers(old: &[KeyShare], threshold: usize, node_ids: &[NodeId]) -> Result<Vec<KeyShare>, MpcError> {
    if old.is_empty() || node_ids.len() < threshold || threshold < 2 { return Err(MpcError::InvalidConfig("invalid rotation set".into())); }
    let ids: Vec<NodeId> = old.iter().map(|s| s.node_id).collect();
    let secret = old.iter().fold(Scalar::ZERO, |acc, share| acc + share.secret_share * compute_lagrange_coefficient(share.node_id, &ids));
    let mut rng = OsRng;
    let coeffs: Vec<Scalar> = (0..threshold).map(|i| if i == 0 { secret } else { Scalar::random(&mut rng) }).collect();
    let master = &secret * &ED25519_BASEPOINT_POINT;
    Ok(node_ids.iter().map(|&id| {
        let x = Scalar::from(id as u64); let mut value = Scalar::ZERO; let mut power = Scalar::ONE;
        for c in &coeffs { value += c * power; power *= x; }
        KeyShare { node_id: id, secret_share: value, public_key: &value * &ED25519_BASEPOINT_POINT, master_public_key: master }
    }).collect())
}
