//! Off-chain FIPS 204 ML-DSA Oracle Attestation Payload Builder
//!
//! Produces the canonical byte payload threshold-signed by `services/mpc-signer/`
//! nodes after verifying a signer's FIPS 204 ML-DSA (L2/L3) signature off-chain.
//! The resulting threshold Ed25519 signature is verified on-chain by
//! `tessera-common::post_quantum::verify_hybrid_pq_auth`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const ORACLE_ATTEST_DOMAIN: &[u8] = b"TESSERA-PQ-MLDSA-ATTEST-V1";

/// ML-DSA security level attested by the MPC oracle (FIPS 204 L2 / L3).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AttestationLevel {
    L2 = 2,
    L3 = 3,
}

impl AttestationLevel {
    pub fn expected_pk_bytes(self) -> usize {
        match self {
            Self::L2 => 1312,
            Self::L3 => 1952,
        }
    }

    pub fn expected_sig_bytes(self) -> usize {
        match self {
            Self::L2 => 2420,
            Self::L3 => 3293,
        }
    }
}

/// Request submitted to the MPC oracle quorum to attest an off-chain ML-DSA verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MlDsaAttestationRequest {
    pub key_hash: [u8; 32],
    pub level: AttestationLevel,
    pub tx_hash: [u8; 32],
    pub nonce: u64,
    pub expiry_ledger: u32,
}

impl MlDsaAttestationRequest {
    /// Compute the key-hash index `SHA-256(ml_dsa_pk)` matching on-chain storage.
    pub fn key_hash_from_pk(ml_dsa_pk: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(ml_dsa_pk);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Encode the exact canonical message bytes that the MPC quorum signs and
    /// `tessera-common::post_quantum::oracle_attestation_payload` verifies on-chain:
    /// `ORACLE_ATTEST_DOMAIN || key_hash || level (u8) || tx_hash || nonce (be) || expiry_ledger (be)`.
    pub fn canonical_attestation_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ORACLE_ATTEST_DOMAIN.len() + 32 + 1 + 32 + 8 + 4);
        out.extend_from_slice(ORACLE_ATTEST_DOMAIN);
        out.extend_from_slice(&self.key_hash);
        out.push(self.level as u8);
        out.extend_from_slice(&self.tx_hash);
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.expiry_ledger.to_be_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canonical_attestation_payload_layout() {
        let pk = vec![0xABu8; AttestationLevel::L2.expected_pk_bytes()];
        let key_hash = MlDsaAttestationRequest::key_hash_from_pk(&pk);
        let req = MlDsaAttestationRequest {
            key_hash,
            level: AttestationLevel::L2,
            tx_hash: [0x11; 32],
            nonce: 7,
            expiry_ledger: 500,
        };
        let payload = req.canonical_attestation_payload();
        assert_eq!(payload.len(), ORACLE_ATTEST_DOMAIN.len() + 32 + 1 + 32 + 8 + 4);
        assert_eq!(&payload[..ORACLE_ATTEST_DOMAIN.len()], ORACLE_ATTEST_DOMAIN);
        assert_eq!(payload[ORACLE_ATTEST_DOMAIN.len() + 32], 2u8);
    }
}
