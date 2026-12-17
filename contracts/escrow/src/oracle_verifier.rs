//! Multi-oracle `k-of-n` Ed25519 inspector verification for `MilestoneEscrow`
//! (issue #546).
//!
//! Each independent inspector oracle holds an Ed25519 public key registered on
//! the milestone escrow. To release a milestone drawdown, at least `k` distinct
//! registered inspectors must sign the domain-separated SHA-256 digest of the
//! canonical XDR-encoded [`MilestoneAttestation`].

use soroban_sdk::{
    contracttype, panic_with_error, xdr::ToXdr, Address, Bytes, BytesN, Env, Vec,
};

use crate::Error;

pub const INSPECTOR_SIGNING_DOMAIN: &[u8] = b"TESSERA_MILESTONE_INSPECTOR_V1";

/// Registered independent inspector oracle on a `MilestoneEscrow`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectorOracle {
    pub oracle: Address,
    pub public_key: BytesN<32>,
}

/// Canonical milestone inspection claim signed by independent inspector oracles.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MilestoneAttestation {
    pub escrow_id: u32,
    pub milestone_index: u32,
    pub approved: bool,
    pub inspection_report_hash: BytesN<32>,
    pub nonce: u64,
}

/// One inspector oracle's Ed25519 signature over [`MilestoneAttestation`].
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectorSignature {
    pub oracle: Address,
    pub signature: BytesN<64>,
}

/// Compute the domain-separated SHA-256 signing message for `attestation`.
pub fn signing_message(env: &Env, attestation: &MilestoneAttestation) -> Bytes {
    let mut payload = Bytes::from_slice(env, INSPECTOR_SIGNING_DOMAIN);
    payload.append(&attestation.clone().to_xdr(env));
    let digest = env.crypto().sha256(&payload);
    Bytes::from_array(env, &digest.to_array())
}

/// Verify that at least `threshold` distinct registered inspector oracles
/// validly signed `attestation`. Panics with a contract [`Error`] on invalid
/// threshold, unknown or duplicate oracle, or insufficient quorum.
pub fn verify_quorum(
    env: &Env,
    inspectors: &Vec<InspectorOracle>,
    threshold: u32,
    attestation: &MilestoneAttestation,
    signatures: &Vec<InspectorSignature>,
) -> u32 {
    if threshold == 0 || threshold > inspectors.len() {
        panic_with_error!(env, Error::InvalidThreshold);
    }
    if signatures.len() < threshold {
        panic_with_error!(env, Error::InsufficientOracleSignatures);
    }

    let message = signing_message(env, attestation);
    let mut seen = Vec::<Address>::new(env);

    for sig in signatures.iter() {
        if seen.contains(&sig.oracle) {
            panic_with_error!(env, Error::DuplicateOracleSignature);
        }
        let pubkey = find_oracle_key(inspectors, &sig.oracle)
            .unwrap_or_else(|| panic_with_error!(env, Error::UnknownInspectorOracle));
        env.crypto()
            .ed25519_verify(&pubkey, &message, &sig.signature);
        seen.push_back(sig.oracle);
    }

    if seen.len() < threshold {
        panic_with_error!(env, Error::InsufficientOracleSignatures);
    }
    seen.len()
}

fn find_oracle_key(inspectors: &Vec<InspectorOracle>, oracle: &Address) -> Option<BytesN<32>> {
    for entry in inspectors.iter() {
        if entry.oracle == *oracle {
            return Some(entry.public_key);
        }
    }
    None
}
