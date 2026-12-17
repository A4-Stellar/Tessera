//! Regulator-auditable ElGamal ciphertexts, stealth outputs, and
//! zero-knowledge Chaum-Pedersen equality proofs over BLS12-381 G1.
//!
//! Each auditable confidential transfer accompanies its Pedersen commitment
//! `C_out = v*G + r*H` with an additive ElGamal ciphertext under the
//! regulator/auditor threshold public key `P_aud = x_aud * G`:
//!
//! ```text
//! c1 = k * G
//! c2 = v * G + k * P_aud
//! ```
//!
//! A non-interactive Chaum-Pedersen / Okamoto equality proof verifies on-chain
//! that the encrypted amount `v` in `(c1, c2)` equals the committed value `v`
//! in `C_out` without revealing `v`, `r`, or `k`. Because ElGamal is
//! additively homomorphic, the contract also maintains per-holder auditable
//! balance ciphertexts that can only be decrypted by a `t-of-n` quorum of
//! regulators coordinating key shares via `services/mpc-signer/`.

use soroban_sdk::crypto::bls12_381::{Fr, G1Affine};
use soroban_sdk::{contracttype, Bytes, BytesN, Env, Vec};

use crate::pedersen::{self, fr_neg, fr_u64, Point};

const AUDIT_CP_DOMAIN: &[u8] = b"tessera.confidential-token.audit-cp.v1";

/// BLS12-381 scalar field modulus `r` (big-endian) for canonical scalar checks.
const FR_MODULUS: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8,
    0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
    0x00, 0x01,
];

/// On-chain configuration for the threshold regulator/auditor view key.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditorConfig {
    /// Combined threshold public key `P_aud = x_aud * G` on BLS12-381 G1.
    pub public_key: Point,
    /// Minimum number of regulator shares required to decrypt (`t >= 2`).
    pub threshold: u32,
    /// Total number of regulator key shares (`n >= t`).
    pub total_shares: u32,
}

/// Optional stealth meta-address `(P_scan, P_spend)` registered by a holder.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StealthMetaAddress {
    pub scan_pk: Point,
    pub spend_pk: Point,
}

/// Ephemeral stealth output attached to an auditable transfer so the recipient
/// can scan incoming transfers without exposing their linkable address.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StealthOutput {
    /// Ephemeral public key `R = r_s * G`.
    pub ephemeral_pk: Point,
    /// One-time destination key `P_one_time = P_spend + H(r_s * P_scan) * G`.
    pub one_time_key: Point,
    /// 1-byte view tag for fast recipient scanning.
    pub view_tag: u32,
}

/// Additive ElGamal ciphertext `(c1 = k*G, c2 = v*G + k*P_aud)` over G1.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ElGamalCiphertext {
    pub c1: Point,
    pub c2: Point,
}

impl ElGamalCiphertext {
    /// Identity ciphertext encrypting `0` with randomness `0`.
    pub fn zero(env: &Env) -> Self {
        let id = pedersen::identity(env);
        Self {
            c1: id.clone(),
            c2: id,
        }
    }

    /// Deterministic public encryption `(0, amount*G)` used for public mint/burn.
    pub fn public_amount(env: &Env, amount: u64) -> Self {
        Self {
            c1: pedersen::identity(env),
            c2: pedersen::public_amount(env, amount),
        }
    }

    /// Homomorphic addition of two ElGamal ciphertexts under the same key.
    pub fn add(env: &Env, a: &Self, b: &Self) -> Self {
        Self {
            c1: pedersen::add(env, &a.c1, &b.c1),
            c2: pedersen::add(env, &a.c2, &b.c2),
        }
    }

    /// Homomorphic subtraction `a - b` of two ElGamal ciphertexts.
    pub fn sub(env: &Env, a: &Self, b: &Self) -> Self {
        Self {
            c1: pedersen::sub(env, &a.c1, &b.c1),
            c2: pedersen::sub(env, &a.c2, &b.c2),
        }
    }
}

/// Non-interactive Chaum-Pedersen / Okamoto zero-knowledge proof that:
/// - `C_out = v*G + r*H`
/// - `c1    = k*G`
/// - `c2    = v*G + k*P_aud`
/// share the exact same secret amount `v`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChaumPedersenProof {
    /// Commitment `T_C = a_v*G + a_r*H`.
    pub t_c: Point,
    /// Commitment `T_1 = a_k*G`.
    pub t_1: Point,
    /// Commitment `T_2 = a_v*G + a_k*P_aud`.
    pub t_2: Point,
    /// Response `z_v = a_v + e*v`.
    pub z_v: BytesN<32>,
    /// Response `z_r = a_r + e*r`.
    pub z_r: BytesN<32>,
    /// Response `z_k = a_k + e*k`.
    pub z_k: BytesN<32>,
}

/// Optional stealth output wrapper compatible with Soroban `#[contracttype]` XDR encoding.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OptionalStealthOutput {
    None,
    Some(StealthOutput),
}

/// Full auditor payload attached to an auditable confidential transfer.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditPayload {
    /// ElGamal-encrypted transfer amount under the regulator threshold key.
    pub ciphertext: ElGamalCiphertext,
    /// ZK equality proof binding `ciphertext` to the Pedersen `amount_commitment`.
    pub equality_proof: ChaumPedersenProof,
    /// Optional stealth output for recipient privacy alongside regulator auditability.
    pub stealth_output: OptionalStealthOutput,
    /// Optional encrypted audit memo payload (bounded by `MAX_MEMO_BYTES`).
    pub encrypted_audit_memo: Bytes,
}

/// Check that a 32-byte big-endian scalar is strictly less than the BLS12-381 Fr modulus.
pub fn is_canonical_scalar(bytes: &BytesN<32>) -> bool {
    let arr = bytes.to_array();
    for i in 0..32 {
        if arr[i] < FR_MODULUS[i] {
            return true;
        }
        if arr[i] > FR_MODULUS[i] {
            return false;
        }
    }
    false
}

/// Derive the Fiat-Shamir challenge `e = H(domain || context || P_aud || C_out || c1 || c2 || T_C || T_1 || T_2)`.
pub fn compute_challenge(
    env: &Env,
    context: &Bytes,
    auditor_pk: &Point,
    amount_commitment: &Point,
    ciphertext: &ElGamalCiphertext,
    t_c: &Point,
    t_1: &Point,
    t_2: &Point,
) -> Fr {
    let mut preimage = Bytes::from_slice(env, AUDIT_CP_DOMAIN);
    preimage.extend_from_array(&context.len().to_be_bytes());
    preimage.append(context);
    preimage.append(&Bytes::from_array(env, &auditor_pk.to_array()));
    preimage.append(&Bytes::from_array(env, &amount_commitment.to_array()));
    preimage.append(&Bytes::from_array(env, &ciphertext.c1.to_array()));
    preimage.append(&Bytes::from_array(env, &ciphertext.c2.to_array()));
    preimage.append(&Bytes::from_array(env, &t_c.to_array()));
    preimage.append(&Bytes::from_array(env, &t_1.to_array()));
    preimage.append(&Bytes::from_array(env, &t_2.to_array()));
    let digest = env.crypto().sha256(&preimage).to_bytes();
    Fr::from_bytes(digest)
}

/// Verify a Chaum-Pedersen equality proof binding `ciphertext` (under `auditor_pk`)
/// to `amount_commitment` (Pedersen commitment `C_out`) and the transfer `context`.
pub fn verify_chaum_pedersen_equality(
    env: &Env,
    auditor_pk: &Point,
    amount_commitment: &Point,
    ciphertext: &ElGamalCiphertext,
    proof: &ChaumPedersenProof,
    context: &Bytes,
) -> bool {
    // 1. Validate all G1 points are in the prime-order subgroup.
    if !pedersen::is_valid_point(env, auditor_pk)
        || !pedersen::is_valid_point(env, amount_commitment)
        || !pedersen::is_valid_point(env, &ciphertext.c1)
        || !pedersen::is_valid_point(env, &ciphertext.c2)
        || !pedersen::is_valid_point(env, &proof.t_c)
        || !pedersen::is_valid_point(env, &proof.t_1)
        || !pedersen::is_valid_point(env, &proof.t_2)
    {
        return false;
    }

    // 2. Validate canonical response scalars.
    if !is_canonical_scalar(&proof.z_v)
        || !is_canonical_scalar(&proof.z_r)
        || !is_canonical_scalar(&proof.z_k)
    {
        return false;
    }

    let z_v = Fr::from_bytes(proof.z_v.clone());
    let z_r = Fr::from_bytes(proof.z_r.clone());
    let z_k = Fr::from_bytes(proof.z_k.clone());
    let e = compute_challenge(
        env,
        context,
        auditor_pk,
        amount_commitment,
        ciphertext,
        &proof.t_c,
        &proof.t_1,
        &proof.t_2,
    );
    let neg_e = fr_neg(env, &e);
    let neg_one = fr_neg(env, &fr_u64(env, 1));

    let bls = env.crypto().bls12_381();
    let g = pedersen::value_base(env);
    let h = pedersen::blinding_base(env);
    let p_aud = G1Affine::from_bytes(auditor_pk.clone());
    let id = pedersen::identity(env);

    // Equation 1: z_v*G + z_r*H - T_C - e*C_out == O
    {
        let mut pts = Vec::new(env);
        pts.push_back(g.clone());
        pts.push_back(h);
        pts.push_back(G1Affine::from_bytes(proof.t_c.clone()));
        pts.push_back(G1Affine::from_bytes(amount_commitment.clone()));

        let mut sc = Vec::new(env);
        sc.push_back(z_v.clone());
        sc.push_back(z_r);
        sc.push_back(neg_one.clone());
        sc.push_back(neg_e.clone());

        if bls.g1_msm(pts, sc).to_bytes() != id {
            return false;
        }
    }

    // Equation 2: z_k*G - T_1 - e*c1 == O
    {
        let mut pts = Vec::new(env);
        pts.push_back(g.clone());
        pts.push_back(G1Affine::from_bytes(proof.t_1.clone()));
        pts.push_back(G1Affine::from_bytes(ciphertext.c1.clone()));

        let mut sc = Vec::new(env);
        sc.push_back(z_k.clone());
        sc.push_back(neg_one.clone());
        sc.push_back(neg_e.clone());

        if bls.g1_msm(pts, sc).to_bytes() != id {
            return false;
        }
    }

    // Equation 3: z_v*G + z_k*P_aud - T_2 - e*c2 == O
    {
        let mut pts = Vec::new(env);
        pts.push_back(g);
        pts.push_back(p_aud);
        pts.push_back(G1Affine::from_bytes(proof.t_2.clone()));
        pts.push_back(G1Affine::from_bytes(ciphertext.c2.clone()));

        let mut sc = Vec::new(env);
        sc.push_back(z_v);
        sc.push_back(z_k);
        sc.push_back(neg_one);
        sc.push_back(neg_e);

        if bls.g1_msm(pts, sc).to_bytes() != id {
            return false;
        }
    }

    true
}
