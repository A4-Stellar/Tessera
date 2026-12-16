//! Post-Quantum Hybrid Authentication & Off-Chain ML-DSA Oracle Attestation Pipeline
//! Issue #540 (superseding the #141 evaluation prototype)
//!
//! # Architecture
//!
//! Soroban enforces a ~100M CPU instruction ceiling per transaction, making pure
//! `no_std` WASM polynomial NTT verification for FIPS 204 ML-DSA (Dilithium)
//! impractical alongside business logic until Soroban exposes a native
//! `ml_dsa_verify` host function.
//!
//! This module implements the production hybrid dual-signature path:
//! 1. **Classical On-Chain Verification**: Verifies an Ed25519 signature over
//!    `(tx_hash, nonce, expiry_ledger)` natively via `env.crypto().ed25519_verify`.
//! 2. **Off-Chain ML-DSA (L2/L3) Threshold Oracle Attestation**: Verifies a
//!    threshold Ed25519 attestation produced by `services/mpc-signer/` confirming
//!    that the signer's FIPS 204 ML-DSA signature over `(tx_hash, nonce, expiry_ledger)`
//!    passed full lattice verification off-chain.
//! 3. **Key-Hash Indexing**: Full ML-DSA public keys (1312–2592 bytes) are stored
//!    in persistent storage indexed by `SHA-256(pk)` so routine verification reads
//!    only a compact metadata record.
//! 4. **Signature-Split Storage**: High-value governance and mint operations can
//!    upload full ML-DSA signatures in bounded persistent chunks keyed by `tx_hash`
//!    for auditability and seamless transition to native host verification.
//! 5. **Migration Toggle**: [`VerificationMode::NativeHostFunction`] allows
//!    swapping in Soroban's native `ml_dsa_verify` host function once available
//!    without changing contract storage layouts.

use soroban_sdk::{contracterror, contracttype, symbol_short, Bytes, BytesN, Env, Symbol};

// ---------------------------------------------------------------------------
// Domain separation tags
// ---------------------------------------------------------------------------

const CLASSICAL_AUTH_DOMAIN: &[u8] = b"TESSERA-PQ-HYBRID-ED25519-V1";
const ORACLE_ATTEST_DOMAIN: &[u8] = b"TESSERA-PQ-MLDSA-ATTEST-V1";

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors that can occur during post-quantum hybrid authentication operations.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum MlDsaError {
    /// The provided public key length does not match the expected size for the
    /// chosen security level.
    InvalidPublicKeySize = 200,
    /// The provided signature length does not match the expected size for the
    /// chosen security level.
    InvalidSignatureSize = 201,
    /// The message is empty or exceeds the maximum supported length.
    InvalidMessageSize = 202,
    /// Signature verification produced a mismatch.
    VerificationFailed = 203,
    /// The remaining Soroban CPU or memory budget is insufficient to complete
    /// verification at the requested security level.
    BudgetExceeded = 204,
    /// An unrecognised or disallowed security level was provided.
    UnsupportedSecurityLevel = 205,
    /// The MPC oracle threshold public key has not been configured.
    OracleNotConfigured = 206,
    /// The attestation's `expiry_ledger` has already passed.
    AttestationExpired = 207,
    /// The `(key_hash, nonce)` pair was already consumed (replay attempt).
    NonceAlreadyUsed = 208,
    /// No active PQ key record exists for the given `key_hash`.
    KeyNotRegistered = 209,
    /// The attestation `tx_hash` does not match the expected operation hash.
    TxHashMismatch = 210,
    /// Native host-function `ml_dsa_verify` is selected but not yet exposed by
    /// the current Soroban protocol host.
    NativeHostVerifyUnavailable = 211,
    /// Invalid signature chunk index or chunk metadata for split storage.
    InvalidSignatureChunk = 212,
}

// ---------------------------------------------------------------------------
// Security level & verification mode enums
// ---------------------------------------------------------------------------

/// NIST ML-DSA (FIPS 204) security levels.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SecurityLevel {
    /// ML-DSA-44 (Dilithium2) — NIST Security Level II (~128-bit).
    L2 = 2,
    /// ML-DSA-65 (Dilithium3) — NIST Security Level III (~192-bit).
    L3 = 3,
    /// ML-DSA-87 (Dilithium5) — NIST Security Level V (~256-bit).
    L5 = 5,
}

/// Migration toggle controlling how ML-DSA signatures are verified.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VerificationMode {
    /// Require classical on-chain Ed25519 + threshold-signed ML-DSA attestation
    /// from `services/mpc-signer/`.
    HybridOracleAttestation = 0,
    /// Use native Soroban host-function `ml_dsa_verify` when available.
    NativeHostFunction = 1,
}

// ---------------------------------------------------------------------------
// Parameter constants (FIPS 204 Table 1)
// ---------------------------------------------------------------------------

pub const ML_DSA_L2_PK_BYTES: u32 = 1312;
pub const ML_DSA_L2_SK_BYTES: u32 = 2560;
pub const ML_DSA_L2_SIG_BYTES: u32 = 2420;

pub const ML_DSA_L3_PK_BYTES: u32 = 1952;
pub const ML_DSA_L3_SK_BYTES: u32 = 4032;
pub const ML_DSA_L3_SIG_BYTES: u32 = 3293;

pub const ML_DSA_L5_PK_BYTES: u32 = 2592;
pub const ML_DSA_L5_SK_BYTES: u32 = 4896;
pub const ML_DSA_L5_SIG_BYTES: u32 = 4595;

const BUDGET_CPU_L2: u64 = 25_000_000;
const BUDGET_CPU_L3: u64 = 35_000_000;
const BUDGET_CPU_L5: u64 = 50_000_000;

const BUDGET_MEM_L2: u64 = 524_288;
const BUDGET_MEM_L3: u64 = 786_432;
const BUDGET_MEM_L5: u64 = 1_048_576;

/// Storage slot size limit in Soroban persistent storage (bytes).
pub const SOROBAN_STORAGE_SLOT_BYTES: u32 = 65_536;

/// Maximum chunk size for signature-split storage (2 KB per chunk keeps
/// individual transaction footprints small).
pub const MAX_SIG_CHUNK_BYTES: u32 = 2_048;

const BUDGET_RECORD_KEY: Symbol = symbol_short!("pq_budget");

// ---------------------------------------------------------------------------
// Storage types & keys
// ---------------------------------------------------------------------------

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
enum PqStorageKey {
    /// Instance: `PqOracleConfig`
    OracleConfig,
    /// Persistent: `PqKeyRecord` indexed by `SHA-256(ml_dsa_pk)`
    KeyMeta(BytesN<32>),
    /// Persistent: full ML-DSA public key bytes indexed by `SHA-256(ml_dsa_pk)`
    KeyBlob(BytesN<32>),
    /// Persistent: consumed `(key_hash, nonce)` replay-protection marker
    UsedNonce(BytesN<32>, u64),
    /// Persistent: `SplitSignatureMeta` indexed by `tx_hash`
    SigMeta(BytesN<32>),
    /// Persistent: individual signature chunk `(tx_hash, chunk_index)`
    SigChunk(BytesN<32>, u32),
}

/// Oracle configuration and native-verification migration toggle.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqOracleConfig {
    /// Master Ed25519 threshold public key of the `services/mpc-signer/` quorum.
    pub oracle_threshold_pk: BytesN<32>,
    /// Active verification mode (hybrid oracle attestation vs native host function).
    pub mode: VerificationMode,
}

/// Compact key-hash indexed metadata record stored in persistent storage.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqKeyRecord {
    /// `SHA-256(ml_dsa_public_key)` used as the persistent storage index.
    pub key_hash: BytesN<32>,
    /// Classical Ed25519 public key bound to this PQ identity.
    pub ed25519_pk: BytesN<32>,
    /// NIST ML-DSA security level (`L2`, `L3`, or `L5`).
    pub level: SecurityLevel,
    /// Byte length of the full ML-DSA public key stored in `KeyBlob(key_hash)`.
    pub pk_len: u32,
    /// Whether this key is currently active.
    pub active: bool,
}

/// Metadata for a signature uploaded via signature-split storage.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SplitSignatureMeta {
    pub tx_hash: BytesN<32>,
    pub key_hash: BytesN<32>,
    pub level: SecurityLevel,
    pub total_chunks: u32,
    pub stored_chunks: u32,
    pub total_bytes: u32,
}

/// Threshold-signed attestation from `services/mpc-signer/` confirming off-chain
/// FIPS 204 ML-DSA (L2/L3) signature verification over `(tx_hash, nonce, expiry_ledger)`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsaOracleAttestation {
    /// `SHA-256(ml_dsa_pk)` identifying the registered PQ key.
    pub key_hash: BytesN<32>,
    /// ML-DSA level verified off-chain (`L2` or `L3`).
    pub level: SecurityLevel,
    /// Hash of the authorized transaction / governance payload / mint request.
    pub tx_hash: BytesN<32>,
    /// Per-key strictly-unique nonce for replay protection.
    pub nonce: u64,
    /// Ledger sequence after which this attestation is invalid.
    pub expiry_ledger: u32,
    /// Threshold Ed25519 signature from `services/mpc-signer/` over
    /// [`oracle_attestation_payload`].
    pub oracle_signature: BytesN<64>,
}

/// Dual-signature hybrid authentication bundle combining on-chain Ed25519
/// verification with an off-chain ML-DSA oracle attestation.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridPqProof {
    /// Classical Ed25519 signature over [`classical_signing_payload`].
    pub ed25519_signature: BytesN<64>,
    /// Off-chain ML-DSA verification attestation from `services/mpc-signer/`.
    pub attestation: MlDsaOracleAttestation,
}

/// Records the Soroban CPU and memory cost of a PQ verification call.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsaBudgetMeasurement {
    pub security_level: SecurityLevel,
    pub cpu_instructions_used: u64,
    pub memory_bytes_used: u64,
    pub verification_passed: bool,
    pub message_len: u32,
}

/// Documents the key and signature sizes for each security level.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKeyConstraints {
    pub security_level: SecurityLevel,
    pub public_key_bytes: u32,
    pub secret_key_bytes: u32,
    pub signature_bytes: u32,
    pub storage_slots_required: u32,
}

// ---------------------------------------------------------------------------
// Parameter lookup helpers
// ---------------------------------------------------------------------------

pub fn params_for_level(level: SecurityLevel) -> (u32, u32, u32) {
    match level {
        SecurityLevel::L2 => (ML_DSA_L2_PK_BYTES, ML_DSA_L2_SK_BYTES, ML_DSA_L2_SIG_BYTES),
        SecurityLevel::L3 => (ML_DSA_L3_PK_BYTES, ML_DSA_L3_SK_BYTES, ML_DSA_L3_SIG_BYTES),
        SecurityLevel::L5 => (ML_DSA_L5_PK_BYTES, ML_DSA_L5_SK_BYTES, ML_DSA_L5_SIG_BYTES),
    }
}

pub fn cpu_budget_for_level(level: SecurityLevel) -> u64 {
    match level {
        SecurityLevel::L2 => BUDGET_CPU_L2,
        SecurityLevel::L3 => BUDGET_CPU_L3,
        SecurityLevel::L5 => BUDGET_CPU_L5,
    }
}

pub fn memory_budget_for_level(level: SecurityLevel) -> u64 {
    match level {
        SecurityLevel::L2 => BUDGET_MEM_L2,
        SecurityLevel::L3 => BUDGET_MEM_L3,
        SecurityLevel::L5 => BUDGET_MEM_L5,
    }
}

pub fn estimate_storage_slots(level: SecurityLevel) -> u32 {
    let (pk_bytes, _, _) = params_for_level(level);
    pk_bytes.div_ceil(SOROBAN_STORAGE_SLOT_BYTES)
}

pub fn public_key_constraints(level: SecurityLevel) -> PublicKeyConstraints {
    let (pk, sk, sig) = params_for_level(level);
    PublicKeyConstraints {
        security_level: level,
        public_key_bytes: pk,
        secret_key_bytes: sk,
        signature_bytes: sig,
        storage_slots_required: estimate_storage_slots(level),
    }
}

pub fn level_name(level: SecurityLevel) -> &'static str {
    match level {
        SecurityLevel::L2 => "ML-DSA-44 (Dilithium2)",
        SecurityLevel::L3 => "ML-DSA-65 (Dilithium3)",
        SecurityLevel::L5 => "ML-DSA-87 (Dilithium5)",
    }
}

// ---------------------------------------------------------------------------
// Oracle configuration & migration toggle
// ---------------------------------------------------------------------------

/// Configure the MPC oracle threshold public key and active verification mode.
/// Caller authorization is the responsibility of the enclosing contract.
pub fn configure_oracle(env: &Env, oracle_threshold_pk: BytesN<32>, mode: VerificationMode) {
    let cfg = PqOracleConfig {
        oracle_threshold_pk,
        mode,
    };
    env.storage()
        .instance()
        .set(&PqStorageKey::OracleConfig, &cfg);
}

/// Toggle between [`VerificationMode::HybridOracleAttestation`] and
/// [`VerificationMode::NativeHostFunction`] without re-registering keys.
pub fn set_verification_mode(env: &Env, mode: VerificationMode) -> Result<(), MlDsaError> {
    let mut cfg: PqOracleConfig = env
        .storage()
        .instance()
        .get(&PqStorageKey::OracleConfig)
        .ok_or(MlDsaError::OracleNotConfigured)?;
    cfg.mode = mode;
    env.storage()
        .instance()
        .set(&PqStorageKey::OracleConfig, &cfg);
    Ok(())
}

/// Return the active oracle configuration, if configured.
pub fn get_oracle_config(env: &Env) -> Option<PqOracleConfig> {
    env.storage().instance().get(&PqStorageKey::OracleConfig)
}

// ---------------------------------------------------------------------------
// Key-hash indexing (SHA-256(pk) -> persistent slot)
// ---------------------------------------------------------------------------

/// Compute the canonical `SHA-256(ml_dsa_pk)` index key.
pub fn compute_key_hash(env: &Env, ml_dsa_pk: &Bytes) -> BytesN<32> {
    env.crypto().sha256(ml_dsa_pk).into()
}

/// Register a hybrid `(ed25519_pk, ml_dsa_pk)` keypair in persistent storage,
/// indexed by `key_hash = SHA-256(ml_dsa_pk)`.
pub fn register_pq_key(
    env: &Env,
    ed25519_pk: &BytesN<32>,
    ml_dsa_pk: &Bytes,
    level: SecurityLevel,
) -> Result<BytesN<32>, MlDsaError> {
    let (expected_pk, _, _) = params_for_level(level);
    if ml_dsa_pk.len() != expected_pk {
        return Err(MlDsaError::InvalidPublicKeySize);
    }
    let key_hash = compute_key_hash(env, ml_dsa_pk);
    let record = PqKeyRecord {
        key_hash: key_hash.clone(),
        ed25519_pk: ed25519_pk.clone(),
        level,
        pk_len: expected_pk,
        active: true,
    };
    env.storage()
        .persistent()
        .set(&PqStorageKey::KeyMeta(key_hash.clone()), &record);
    env.storage()
        .persistent()
        .set(&PqStorageKey::KeyBlob(key_hash.clone()), ml_dsa_pk);
    Ok(key_hash)
}

/// Deactivate a registered PQ key by its `key_hash`.
pub fn revoke_pq_key(env: &Env, key_hash: &BytesN<32>) -> Result<(), MlDsaError> {
    let mut record: PqKeyRecord = env
        .storage()
        .persistent()
        .get(&PqStorageKey::KeyMeta(key_hash.clone()))
        .ok_or(MlDsaError::KeyNotRegistered)?;
    record.active = false;
    env.storage()
        .persistent()
        .set(&PqStorageKey::KeyMeta(key_hash.clone()), &record);
    Ok(())
}

/// Look up compact PQ key metadata by `key_hash`.
pub fn get_pq_key_record(env: &Env, key_hash: &BytesN<32>) -> Option<PqKeyRecord> {
    env.storage()
        .persistent()
        .get(&PqStorageKey::KeyMeta(key_hash.clone()))
}

/// Load the full ML-DSA public key bytes from persistent storage by `key_hash`.
pub fn get_pq_public_key(env: &Env, key_hash: &BytesN<32>) -> Option<Bytes> {
    env.storage()
        .persistent()
        .get(&PqStorageKey::KeyBlob(key_hash.clone()))
}

/// Check whether `(key_hash, nonce)` has already been consumed.
pub fn is_nonce_used(env: &Env, key_hash: &BytesN<32>, nonce: u64) -> bool {
    env.storage()
        .persistent()
        .get(&PqStorageKey::UsedNonce(key_hash.clone(), nonce))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Signature-split storage (for high-value governance / mint operations)
// ---------------------------------------------------------------------------

/// Upload one chunk of a full ML-DSA signature into persistent split storage
/// keyed by `(tx_hash, chunk_index)`.
#[allow(clippy::too_many_arguments)]
pub fn store_signature_chunk(
    env: &Env,
    tx_hash: &BytesN<32>,
    key_hash: &BytesN<32>,
    level: SecurityLevel,
    chunk_index: u32,
    total_chunks: u32,
    chunk: &Bytes,
) -> Result<SplitSignatureMeta, MlDsaError> {
    if total_chunks == 0 || chunk_index >= total_chunks || chunk.is_empty() || chunk.len() > MAX_SIG_CHUNK_BYTES {
        return Err(MlDsaError::InvalidSignatureChunk);
    }
    let (_, _, expected_sig) = params_for_level(level);

    let meta_key = PqStorageKey::SigMeta(tx_hash.clone());
    let mut meta: SplitSignatureMeta = env
        .storage()
        .persistent()
        .get(&meta_key)
        .unwrap_or(SplitSignatureMeta {
            tx_hash: tx_hash.clone(),
            key_hash: key_hash.clone(),
            level,
            total_chunks,
            stored_chunks: 0,
            total_bytes: 0,
        });

    if meta.key_hash != *key_hash || meta.level != level || meta.total_chunks != total_chunks {
        return Err(MlDsaError::InvalidSignatureChunk);
    }

    let chunk_key = PqStorageKey::SigChunk(tx_hash.clone(), chunk_index);
    let already_exists = env.storage().persistent().has(&chunk_key);
    if !already_exists {
        let new_total = meta
            .total_bytes
            .checked_add(chunk.len())
            .ok_or(MlDsaError::InvalidSignatureSize)?;
        if new_total > expected_sig {
            return Err(MlDsaError::InvalidSignatureSize);
        }
        meta.stored_chunks += 1;
        meta.total_bytes = new_total;
    }

    env.storage().persistent().set(&chunk_key, chunk);
    env.storage().persistent().set(&meta_key, &meta);
    Ok(meta)
}

/// Reassemble a complete ML-DSA signature from signature-split storage.
pub fn load_split_signature(env: &Env, tx_hash: &BytesN<32>) -> Result<Bytes, MlDsaError> {
    let meta: SplitSignatureMeta = env
        .storage()
        .persistent()
        .get(&PqStorageKey::SigMeta(tx_hash.clone()))
        .ok_or(MlDsaError::InvalidSignatureChunk)?;

    let (_, _, expected_sig) = params_for_level(meta.level);
    if meta.stored_chunks != meta.total_chunks || meta.total_bytes != expected_sig {
        return Err(MlDsaError::InvalidSignatureSize);
    }

    let mut full = Bytes::new(env);
    for idx in 0..meta.total_chunks {
        let chunk: Bytes = env
            .storage()
            .persistent()
            .get(&PqStorageKey::SigChunk(tx_hash.clone(), idx))
            .ok_or(MlDsaError::InvalidSignatureChunk)?;
        full.append(&chunk);
    }

    if full.len() != expected_sig {
        return Err(MlDsaError::InvalidSignatureSize);
    }
    Ok(full)
}

// ---------------------------------------------------------------------------
// Canonical signing payloads
// ---------------------------------------------------------------------------

/// Build the canonical message signed by the classical Ed25519 key:
/// `CLASSICAL_AUTH_DOMAIN || key_hash || tx_hash || nonce (be) || expiry_ledger (be)`.
pub fn classical_signing_payload(
    env: &Env,
    key_hash: &BytesN<32>,
    tx_hash: &BytesN<32>,
    nonce: u64,
    expiry_ledger: u32,
) -> Bytes {
    let mut msg = Bytes::from_slice(env, CLASSICAL_AUTH_DOMAIN);
    msg.append(&Bytes::from_array(env, &key_hash.to_array()));
    msg.append(&Bytes::from_array(env, &tx_hash.to_array()));
    msg.extend_from_array(&nonce.to_be_bytes());
    msg.extend_from_array(&expiry_ledger.to_be_bytes());
    msg
}

/// Build the canonical message threshold-signed by `services/mpc-signer/`
/// attesting that the off-chain FIPS 204 ML-DSA signature verified:
/// `ORACLE_ATTEST_DOMAIN || key_hash || level (u8) || tx_hash || nonce (be) || expiry_ledger (be)`.
pub fn oracle_attestation_payload(env: &Env, attestation: &MlDsaOracleAttestation) -> Bytes {
    let mut msg = Bytes::from_slice(env, ORACLE_ATTEST_DOMAIN);
    msg.append(&Bytes::from_array(env, &attestation.key_hash.to_array()));
    let level_byte: u8 = match attestation.level {
        SecurityLevel::L2 => 2,
        SecurityLevel::L3 => 3,
        SecurityLevel::L5 => 5,
    };
    msg.push_back(level_byte);
    msg.append(&Bytes::from_array(env, &attestation.tx_hash.to_array()));
    msg.extend_from_array(&attestation.nonce.to_be_bytes());
    msg.extend_from_array(&attestation.expiry_ledger.to_be_bytes());
    msg
}

// ---------------------------------------------------------------------------
// Hybrid dual-signature verification pipeline
// ---------------------------------------------------------------------------

/// Verify a hybrid post-quantum authentication proof for `expected_tx_hash`.
///
/// Steps:
/// 1. Validates oracle configuration, `tx_hash` binding, security level (L2/L3),
///    `expiry_ledger`, and single-use `(key_hash, nonce)` replay protection.
/// 2. Resolves the registered key record via `key_hash = SHA-256(pk)`.
/// 3. Verifies the classical Ed25519 signature natively on-chain.
/// 4. Dispatches based on [`VerificationMode`]:
///    - [`VerificationMode::HybridOracleAttestation`]: verifies the threshold
///      Ed25519 attestation from `services/mpc-signer/`.
///    - [`VerificationMode::NativeHostFunction`]: loads the full ML-DSA key and
///      split-stored signature and invokes the native host-function hook
///      (currently returns [`MlDsaError::NativeHostVerifyUnavailable`] until
///      Soroban exposes `ml_dsa_verify`).
/// 5. Records `(key_hash, nonce)` as consumed in persistent storage.
pub fn verify_hybrid_pq_auth(
    env: &Env,
    expected_tx_hash: &BytesN<32>,
    proof: &HybridPqProof,
) -> Result<PqKeyRecord, MlDsaError> {
    let cfg = get_oracle_config(env).ok_or(MlDsaError::OracleNotConfigured)?;
    let att = &proof.attestation;

    if att.tx_hash != *expected_tx_hash {
        return Err(MlDsaError::TxHashMismatch);
    }

    // Hybrid off-chain oracle pipeline supports FIPS 204 L2 and L3.
    if !matches!(att.level, SecurityLevel::L2 | SecurityLevel::L3) {
        return Err(MlDsaError::UnsupportedSecurityLevel);
    }

    if env.ledger().sequence() > att.expiry_ledger {
        return Err(MlDsaError::AttestationExpired);
    }

    let nonce_key = PqStorageKey::UsedNonce(att.key_hash.clone(), att.nonce);
    if env
        .storage()
        .persistent()
        .get::<PqStorageKey, bool>(&nonce_key)
        .unwrap_or(false)
    {
        return Err(MlDsaError::NonceAlreadyUsed);
    }

    let record = get_pq_key_record(env, &att.key_hash).ok_or(MlDsaError::KeyNotRegistered)?;
    if !record.active || record.level != att.level {
        return Err(MlDsaError::KeyNotRegistered);
    }

    // 1. Classical Ed25519 verification on-chain (traps if invalid).
    let classical_msg = classical_signing_payload(
        env,
        &att.key_hash,
        &att.tx_hash,
        att.nonce,
        att.expiry_ledger,
    );
    env.crypto()
        .ed25519_verify(&record.ed25519_pk, &classical_msg, &proof.ed25519_signature);

    // 2. Post-quantum verification path (oracle attestation vs native host toggle).
    match cfg.mode {
        VerificationMode::HybridOracleAttestation => {
            let attest_msg = oracle_attestation_payload(env, att);
            env.crypto().ed25519_verify(
                &cfg.oracle_threshold_pk,
                &attest_msg,
                &att.oracle_signature,
            );
        }
        VerificationMode::NativeHostFunction => {
            let _full_pk = get_pq_public_key(env, &att.key_hash).ok_or(MlDsaError::KeyNotRegistered)?;
            let _full_sig = load_split_signature(env, expected_tx_hash)?;
            // Migration hook: replace this error with `env.crypto().ml_dsa_verify(...)`
            // once Soroban Protocol exposes the native ML-DSA host function.
            return Err(MlDsaError::NativeHostVerifyUnavailable);
        }
    }

    // 3. Mark nonce consumed for replay protection.
    env.storage().persistent().set(&nonce_key, &true);

    Ok(record)
}

// ---------------------------------------------------------------------------
// Budget measurement helpers (testutils-only: `env.budget()` requires testutils)
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "testutils"))]
pub fn check_budget_feasibility(env: &Env, level: SecurityLevel) -> Result<(), MlDsaError> {
    let required_cpu = cpu_budget_for_level(level);
    let used_cpu = env.cost_estimate().budget().cpu_instruction_cost();
    let total_cap: u64 = 100_000_000;
    if used_cpu + required_cpu > total_cap {
        return Err(MlDsaError::BudgetExceeded);
    }
    Ok(())
}

#[cfg(any(test, feature = "testutils"))]
pub fn record_budget_measurement(
    env: &Env,
    level: SecurityLevel,
    cpu_instructions_used: u64,
    memory_bytes_used: u64,
    verification_passed: bool,
    message_len: u32,
) -> MlDsaBudgetMeasurement {
    let measurement = MlDsaBudgetMeasurement {
        security_level: level,
        cpu_instructions_used,
        memory_bytes_used,
        verification_passed,
        message_len,
    };
    env.storage()
        .instance()
        .set(&BUDGET_RECORD_KEY, &measurement);
    measurement
}

#[cfg(any(test, feature = "testutils"))]
pub fn get_last_budget_measurement(env: &Env) -> Option<MlDsaBudgetMeasurement> {
    env.storage().instance().get(&BUDGET_RECORD_KEY)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{contract, contractimpl, Env};

    #[contract]
    struct DummyPqContract;

    #[contractimpl]
    impl DummyPqContract {}

    fn bytes_of(env: &Env, value: u8, len: u32) -> Bytes {
        let mut b = Bytes::new(env);
        for _ in 0..len {
            b.push_back(value);
        }
        b
    }

    #[test]
    fn test_params_and_constraints() {
        assert_eq!(params_for_level(SecurityLevel::L2), (1312, 2560, 2420));
        assert_eq!(params_for_level(SecurityLevel::L3), (1952, 4032, 3293));
        assert_eq!(params_for_level(SecurityLevel::L5), (2592, 4896, 4595));
        assert_eq!(estimate_storage_slots(SecurityLevel::L2), 1);
        assert_eq!(estimate_storage_slots(SecurityLevel::L3), 1);
        assert_eq!(estimate_storage_slots(SecurityLevel::L5), 1);
        assert_eq!(level_name(SecurityLevel::L2), "ML-DSA-44 (Dilithium2)");
        assert_eq!(level_name(SecurityLevel::L3), "ML-DSA-65 (Dilithium3)");
        assert_eq!(level_name(SecurityLevel::L5), "ML-DSA-87 (Dilithium5)");
    }

    #[test]
    fn test_key_hash_indexing_and_revocation() {
        let env = Env::default();
        let contract_id = env.register(DummyPqContract, ());
        env.as_contract(&contract_id, || {
            let ed_pk = BytesN::from_array(&env, &[0x11; 32]);
            let bad_pk = bytes_of(&env, 0xAB, 100);
            assert_eq!(
                register_pq_key(&env, &ed_pk, &bad_pk, SecurityLevel::L2),
                Err(MlDsaError::InvalidPublicKeySize)
            );

            let ml_pk = bytes_of(&env, 0xAB, ML_DSA_L2_PK_BYTES);
            let key_hash = register_pq_key(&env, &ed_pk, &ml_pk, SecurityLevel::L2).unwrap();
            assert_eq!(key_hash, compute_key_hash(&env, &ml_pk));

            let rec = get_pq_key_record(&env, &key_hash).unwrap();
            assert_eq!(rec.ed25519_pk, ed_pk);
            assert_eq!(rec.pk_len, ML_DSA_L2_PK_BYTES);
            assert!(rec.active);
            assert_eq!(get_pq_public_key(&env, &key_hash).unwrap().len(), ML_DSA_L2_PK_BYTES);

            revoke_pq_key(&env, &key_hash).unwrap();
            assert!(!get_pq_key_record(&env, &key_hash).unwrap().active);
        });
    }

    #[test]
    fn test_signature_split_storage_roundtrip() {
        let env = Env::default();
        let contract_id = env.register(DummyPqContract, ());
        env.as_contract(&contract_id, || {
            let tx_hash = BytesN::from_array(&env, &[0x44; 32]);
            let key_hash = BytesN::from_array(&env, &[0x55; 32]);

            // L2 signature = 2420 bytes split across 2 chunks (2000 + 420).
            let c0 = bytes_of(&env, 0xAA, 2000);
            let c1 = bytes_of(&env, 0xBB, 420);
            let m0 = store_signature_chunk(
                &env,
                &tx_hash,
                &key_hash,
                SecurityLevel::L2,
                0,
                2,
                &c0,
            )
            .unwrap();
            assert_eq!(m0.stored_chunks, 1);
            assert_eq!(load_split_signature(&env, &tx_hash), Err(MlDsaError::InvalidSignatureSize));

            let m1 = store_signature_chunk(
                &env,
                &tx_hash,
                &key_hash,
                SecurityLevel::L2,
                1,
                2,
                &c1,
            )
            .unwrap();
            assert_eq!(m1.stored_chunks, 2);
            assert_eq!(m1.total_bytes, ML_DSA_L2_SIG_BYTES);

            let reassembled = load_split_signature(&env, &tx_hash).unwrap();
            assert_eq!(reassembled.len(), ML_DSA_L2_SIG_BYTES);
            assert_eq!(reassembled.get(0).unwrap(), 0xAA);
            assert_eq!(reassembled.get(2000).unwrap(), 0xBB);
        });
    }

    #[test]
    fn test_oracle_mode_toggle() {
        let env = Env::default();
        let contract_id = env.register(DummyPqContract, ());
        env.as_contract(&contract_id, || {
            assert_eq!(
                set_verification_mode(&env, VerificationMode::NativeHostFunction),
                Err(MlDsaError::OracleNotConfigured)
            );
            let oracle_pk = BytesN::from_array(&env, &[0x22; 32]);
            configure_oracle(&env, oracle_pk.clone(), VerificationMode::HybridOracleAttestation);
            assert_eq!(
                get_oracle_config(&env).unwrap().mode,
                VerificationMode::HybridOracleAttestation
            );
            set_verification_mode(&env, VerificationMode::NativeHostFunction).unwrap();
            assert_eq!(
                get_oracle_config(&env).unwrap().mode,
                VerificationMode::NativeHostFunction
            );
        });
    }
}
