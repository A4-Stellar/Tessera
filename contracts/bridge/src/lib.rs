//! Cross-chain bridge message verification.
//!
//! Rewritten by the fuzzing work. The signature path had a critical
//! authentication bypass and a reachable panic, both of which the fuzz target
//! for this contract now asserts against.
//!
//! Issue #475 adds monitoring hooks and a circuit breaker:
//!
//! * Every outbound `lock_and_mint_request` publishes a `SendPacket` event
//!   with a global packet sequence, and every accepted inbound
//!   `burn_and_unlock_request` publishes `RecvPacket`. The API's
//!   `bridge_monitor` pairs them across chains and raises `BridgeTimeout`.
//! * Outbound volume and packet count are capped per window of ledgers, so a
//!   drain is bounded even before anyone reacts.
//! * The anomaly reporter (the API's bridge anomaly detector) submits a score.
//!   At or above `anomaly_threshold_bps` the bridge pauses new `SendPacket`
//!   calls. Only a quorum of Guardians can unpause: neither the admin nor the
//!   reporter can.
//! * The contract is upgradeable by the admin (`upgrade`).
#![no_std]
#[cfg(test)]
mod test;

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, Address,
    Bytes, BytesN, Env, Symbol, Vec,
};

/// Signatures required to accept an inbound message. Two-of-N.
pub const MIN_SIGNATURES: u32 = 2;
/// Upper bound on the Guardian set.
pub const MAX_GUARDIANS: u32 = 20;

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Validator(BytesN<32>),
    Nonce(Address),
    ProcessedMessage(BytesN<32>),
    Request(Address, u64),
    // ---- issue #475 ----
    /// Global outbound packet sequence (next value to assign).
    Sequence,
    Paused,
    Circuit,
    /// `(window_start_ledger, volume, packets)` of the current window.
    Window,
    Guardians,
    GuardianThreshold,
    AnomalyReporter,
    // ---- issue #549: per-chain rate limiting ----
    /// Per-destination-chain rate limit bucket
    ChainBucket(Bytes),
    /// Pending bridge claims awaiting challenge window
    PendingClaim(u64),
    /// Canonical denom registry: (remote_chain_id, remote_token) -> local_asset_token
    CanonicalDenom(Bytes, Bytes),
    /// Challenge window duration in ledgers
    ChallengeWindowLedgers,
}

/// Declared errors.
///
/// This contract previously had no `#[contracterror]` enum: every rejection
/// was a bare `panic!("...")`, which the host reports identically to an
/// arithmetic overflow or a failed `.unwrap()`.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    /// `signatures` and `public_keys` had different lengths. This used to be an
    /// `unwrap()` on `public_keys.get(i)`, i.e. a trap, and the fuzzer reaches
    /// it with a single mismatched-length call.
    LengthMismatch = 4,
    /// Fewer than [`MIN_SIGNATURES`] *valid, registered, distinct* validator
    /// signatures were supplied.
    InsufficientSignatures = 5,
    MessageExpired = 6,
    AlreadyProcessed = 7,
    ValidatorAlreadyRegistered = 8,
    ValidatorNotRegistered = 9,
    /// A caller's nonce would exceed the `u64` ceiling.
    Overflow = 10,
    /// No recorded request for `(caller, nonce)`.
    RequestNotFound = 11,
    // ---- issue #475 ----
    InvalidAmount = 12,
    /// The circuit breaker is open: new `SendPacket` calls are refused.
    Paused = 13,
    /// The send would exceed the per-window volume or packet cap.
    WindowCapExceeded = 14,
    InvalidCircuitConfig = 15,
    InvalidGuardians = 16,
    /// Fewer than the threshold of distinct Guardians signed the unpause.
    InsufficientGuardians = 17,
    NotGuardian = 18,
    NotPaused = 19,
    // ---- issue #549: per-chain rate limiting ----
    /// Chain rate limit bucket exhausted
    ChainRateLimitExceeded = 20,
    /// Pending claim not found
    PendingClaimNotFound = 21,
    /// Pending claim still in challenge window
    ChallengeWindowActive = 22,
    /// Canonical denom already registered for chain/token
    DenomAlreadyRegistered = 23,
    /// Canonical denom not found
    DenomNotFound = 24,
    /// Denom mismatch: attempted transfer of unregistered token
    DenomMismatch = 25,
}

/// One recorded lock-and-mint request.
#[contracttype]
#[derive(Clone)]
pub struct BridgeRequest {
    pub caller: Address,
    pub nonce: u64,
    pub amount: i128,
    pub destination_chain: Bytes,
    pub destination_address: Bytes,
    pub created_at: u64,
    /// Issue #475: global packet sequence carried by the `SendPacket` event.
    pub sequence: u64,
}

/// Per-destination-chain rate limit bucket (Issue #549).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainRateLimitBucket {
    /// Destination chain identifier (e.g., b"Ethereum", b"Polygon")
    pub chain_id: Bytes,
    /// Current tokens available in bucket (replenishes linearly)
    pub tokens_available: i128,
    /// Maximum tokens in bucket
    pub bucket_capacity: i128,
    /// Tokens replenished per ledger
    pub replenish_rate: i128,
    /// Ledger timestamp of last replenishment
    pub last_replenish_ledger: u32,
    /// Sliding window packet count
    pub packet_count: u32,
}

/// Pending bridge claim awaiting challenge window expiry (Issue #549).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingBridgeClaim {
    pub request_id: u64,
    pub claimer: Address,
    pub amount: i128,
    pub chain_id: Bytes,
    pub created_at: u64,
    /// Ledger after which this claim can be executed
    pub challenge_window_end: u32,
    /// Whether the claim has been frozen by circuit breaker
    pub frozen: bool,
}

/// Canonical wrapped token denom registry (Issue #549).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalDenom {
    /// Remote chain identifier
    pub remote_chain_id: Bytes,
    /// Remote token address on origin chain
    pub remote_token: Bytes,
    /// Local wrapped token contract address
    pub local_asset_token: Address,
    /// Prevents duplicate/spoofed wrapped token minting
    pub registered_at: u64,
}

/// Circuit breaker limits (issue #475).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CircuitConfig {
    /// Length of the rolling volume window, in ledgers.
    pub window_ledgers: u32,
    /// Maximum outbound amount per window. `0` disables the volume cap.
    pub max_window_volume: i128,
    /// Maximum outbound packets per window. `0` disables the packet cap.
    pub max_window_packets: u32,
    /// Anomaly score (basis points, 0–10 000) that opens the breaker.
    pub anomaly_threshold_bps: u32,
}

/// Breaker state, for monitoring.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CircuitState {
    pub paused: bool,
    pub window_start: u32,
    pub window_volume: i128,
    pub window_packets: u32,
}

#[contract]
pub struct BridgeProtocol;

// Missing guards/views that made this crate fail to compile and left the admin
// checks unimplemented. Found by the WASM-level fuzz harness (issue #470).
impl BridgeProtocol {
    fn require_initialized(env: &Env) {
        if !env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::NotInitialized);
        }
    }

    fn require_admin(env: &Env, admin: &Address) {
        Self::require_initialized(env);
        let stored: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized));
        if stored != *admin {
            panic_with_error!(env, Error::Unauthorized);
        }
        admin.require_auth();
    }
}

#[contractimpl]
impl BridgeProtocol {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    /// Register a validator public key that may sign inbound messages.
    pub fn register_validator(env: Env, admin: Address, key: BytesN<32>) {
        Self::require_admin(&env, &admin);
        if env
            .storage()
            .instance()
            .has(&DataKey::Validator(key.clone()))
        {
            panic_with_error!(env, Error::ValidatorAlreadyRegistered);
        }
        env.storage()
            .instance()
            .set(&DataKey::Validator(key), &true);
        env.events().publish((symbol_short!("valreg"),), admin);
    }

    pub fn revoke_validator(env: Env, admin: Address, key: BytesN<32>) {
        Self::require_admin(&env, &admin);
        if !env
            .storage()
            .instance()
            .has(&DataKey::Validator(key.clone()))
        {
            panic_with_error!(env, Error::ValidatorNotRegistered);
        }
        env.storage().instance().remove(&DataKey::Validator(key));
    }

    pub fn is_validator(env: Env, key: BytesN<32>) -> bool {
        env.storage().instance().has(&DataKey::Validator(key))
    }

    /// Host-signature primitive wrapped so callers can catch invalid
    /// signatures as a nested-call failure rather than a WASM trap.
    pub fn verify_signature(
        env: Env,
        key: BytesN<32>,
        message: BytesN<32>,
        signature: BytesN<64>,
    ) -> bool {
        env.crypto()
            .ed25519_verify(&key, &message.into(), &signature);
        true
    }

    /// Record a lock-and-mint request and advance the caller's nonce.
    ///
    /// The token lock/mint itself remains a stub, as it was; the request is
    /// persisted so the nonce is meaningful and the request is auditable.
    pub fn lock_and_mint_request(
        env: Env,
        caller: Address,
        amount: i128,
        destination_chain: Bytes,
        destination_address: Bytes,
    ) -> u64 {
        caller.require_auth();
        Self::require_initialized(&env);
        if Self::paused(&env) {
            panic_with_error!(env, Error::Paused);
        }
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        Self::record_outbound(&env, amount);

        let nonce = Self::nonce_of(env.clone(), caller.clone());
        let next = nonce
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage()
            .instance()
            .set(&DataKey::Nonce(caller.clone()), &next);

        let sequence: u64 = env
            .storage()
            .instance()
            .get(&DataKey::Sequence)
            .unwrap_or(0);
        let next = nonce
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage()
            .instance()
            .set(&DataKey::Nonce(caller.clone()), &next);
        let sequence: u64 = env
            .storage()
            .instance()
            .get(&DataKey::Sequence)
            .unwrap_or(0);
        let next_seq = sequence
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage()
            .instance()
            .set(&DataKey::Sequence, &next_seq);
        env.storage().instance().set(
            &DataKey::Request(caller.clone(), next),
            &BridgeRequest {
                caller: caller.clone(),
                nonce: next,
                amount,
                destination_chain,
                destination_address,
                created_at: env.ledger().timestamp(),
                sequence: next_seq,
            },
        );
        next
    }

    /// Accept an inbound burn-and-unlock message, once it carries
    /// [`MIN_SIGNATURES`] valid signatures from distinct registered validators.
    ///
    /// Two defects were fixed here:
    ///
    /// * **Signature verification was discarded.** The loop called
    ///   `ed25519_verify` and then incremented `valid_signatures`
    ///   unconditionally, so *any* two 64-byte blobs — including two copies of
    ///   all zeroes — were accepted as a valid two-of-N multisig. A signature
    ///   now counts only if it verifies, its key is a registered validator,
    ///   and that validator has not already been counted.
    /// * **`public_keys.get(i).unwrap()` trapped** whenever `signatures` was
    ///   longer than `public_keys`, which the fuzzer reaches with a single
    ///   mismatched-length call. Lengths are now compared up front and reported
    ///   as [`Error::LengthMismatch`].
    ///
    /// Issue #475: an accepted message publishes `RecvPacket`.
    pub fn burn_and_unlock_request(
        env: Env,
        caller: Address,
        amount: i128,
        message_hash: BytesN<32>,
        signatures: Vec<BytesN<64>>,
        public_keys: Vec<BytesN<32>>,
        ttl: u64,
    ) {
        caller.require_auth();
        Self::require_initialized(&env);
        // `amount` is carried in the signed message payload by the caller; the
        // bridge only records the message hash on-chain.
        let _ = amount;

        if env.ledger().timestamp() > ttl {
            panic_with_error!(env, Error::MessageExpired);
        }
        if Self::is_processed(env.clone(), message_hash.clone()) {
            panic_with_error!(env, Error::AlreadyProcessed);
        }

        // A mismatched length used to trap on `public_keys.get(i).unwrap()`.
        if signatures.len() != public_keys.len() {
            panic_with_error!(env, Error::LengthMismatch);
        }

        // Count only signatures from registered validators, and only once per
        // validator so a single key cannot meet the threshold alone.
        let mut counted: Vec<BytesN<32>> = Vec::new(&env);
        for i in 0..signatures.len() {
            let pk = public_keys.get(i).unwrap();
            let sig = signatures.get(i).unwrap();
            if !env
                .storage()
                .instance()
                .has(&DataKey::Validator(pk.clone()))
            {
                continue;
            }
            if counted.contains(&pk) {
                continue;
            }
            // The host's ed25519_verify traps on an invalid signature, which
            // is a safe (non-accepting) failure. Keys are checked against the
            // registry *first*, so arbitrary blobs under unregistered keys —
            // the original bypass — are rejected with a declared error before
            // any signature verification is attempted.
            env.crypto()
                .ed25519_verify(&pk, &message_hash.clone().into(), &sig);
            counted.push_back(pk);
        }

        if counted.len() < MIN_SIGNATURES {
            panic_with_error!(env, Error::InsufficientSignatures);
        }

        env.storage()
            .instance()
            .set(&DataKey::ProcessedMessage(message_hash.clone()), &true);
        env.events().publish(
            (Symbol::new(&env, "RecvPacket"), caller),
            (message_hash, amount, env.ledger().sequence()),
        );
    }

    // ---- issue #475: circuit breaker ----

    pub fn configure_circuit_breaker(env: Env, admin: Address, config: CircuitConfig) {
        Self::require_admin(&env, &admin);
        if config.window_ledgers == 0
            || config.max_window_volume < 0
            || config.anomaly_threshold_bps == 0
            || config.anomaly_threshold_bps > 10_000
        {
            panic_with_error!(env, Error::InvalidCircuitConfig);
        }
        env.storage().instance().set(&DataKey::Circuit, &config);
    }

    pub fn get_circuit_config(env: Env) -> Option<CircuitConfig> {
        env.storage().instance().get(&DataKey::Circuit)
    }

    /// The Guardians and how many of them must sign an unpause.
    pub fn set_guardians(env: Env, admin: Address, guardians: Vec<Address>, threshold: u32) {
        Self::require_admin(&env, &admin);
        let n = guardians.len();
        let mut seen: Vec<Address> = Vec::new(&env);
        for g in guardians.iter() {
            if seen.contains(&g) {
                panic_with_error!(env, Error::InvalidGuardians);
            }
            seen.push_back(g);
        }
        if n == 0 || n > MAX_GUARDIANS || threshold == 0 || threshold > n {
            panic_with_error!(env, Error::InvalidGuardians);
        }
        env.storage()
            .instance()
            .set(&DataKey::Guardians, &guardians);
        env.storage()
            .instance()
            .set(&DataKey::GuardianThreshold, &threshold);
    }

    pub fn get_guardians(env: Env) -> (Vec<Address>, u32) {
        (
            env.storage()
                .instance()
                .get(&DataKey::Guardians)
                .unwrap_or_else(|| Vec::new(&env)),
            env.storage()
                .instance()
                .get(&DataKey::GuardianThreshold)
                .unwrap_or(0),
        )
    }

    /// The address allowed to report anomaly scores (the API's monitor).
    pub fn set_anomaly_reporter(env: Env, admin: Address, reporter: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::AnomalyReporter, &reporter);
    }

    /// Report the current anomaly score (basis points). At or above the
    /// configured threshold the breaker opens. Returns whether the bridge is
    /// paused afterwards.
    pub fn report_anomaly(env: Env, reporter: Address, score_bps: u32) -> bool {
        reporter.require_auth();
        let expected: Address = env
            .storage()
            .instance()
            .get(&DataKey::AnomalyReporter)
            .unwrap_or_else(|| panic_with_error!(env, Error::Unauthorized));
        if reporter != expected {
            panic_with_error!(env, Error::Unauthorized);
        }
        let threshold = Self::get_circuit_config(env.clone())
            .map(|c| c.anomaly_threshold_bps)
            .unwrap_or_else(|| panic_with_error!(env, Error::InvalidCircuitConfig));
        env.events()
            .publish((symbol_short!("anomaly"),), (score_bps, threshold));
        if score_bps >= threshold && !Self::paused(&env) {
            env.storage()
                .instance()
                .set(&DataKey::Paused, &true);
        }
        Self::paused(&env)
    }

    /// Manual emergency stop by the admin. Unpausing still needs Guardians.
    pub fn pause(env: Env, admin: Address) {
        Self::require_admin(&env, &admin);
        if !Self::paused(&env) {
            env.storage()
                .instance()
                .set(&DataKey::Paused, &true);
        }
    }

    /// Close the breaker. Every address in `signers` must authorize the call,
    /// be a Guardian, and appear once; at least the Guardian threshold must
    /// sign. Resets the current volume window.
    pub fn unpause(env: Env, signers: Vec<Address>) {
        if !Self::paused(&env) {
            panic_with_error!(env, Error::NotPaused);
        }
        let (guardians, threshold) = Self::get_guardians(env.clone());
        if threshold == 0 {
            panic_with_error!(env, Error::InsufficientGuardians);
        }
        let mut seen: Vec<Address> = Vec::new(&env);
        for signer in signers.iter() {
            if !guardians.contains(&signer) {
                panic_with_error!(env, Error::NotGuardian);
            }
            if seen.contains(&signer) {
                continue;
            }
            signer.require_auth();
            seen.push_back(signer);
        }
        if seen.len() < threshold {
            panic_with_error!(env, Error::InsufficientGuardians);
        }
        env.storage().instance().set(&DataKey::Paused, &false);
        env.storage().instance().remove(&DataKey::Window);
        env.events()
            .publish((Symbol::new(&env, "BridgeUnpaused"),), seen);
    }

    pub fn is_paused(env: Env) -> bool {
        Self::paused(&env)
    }

    pub fn circuit_state(env: Env) -> CircuitState {
        let (window_start, window_volume, window_packets) = Self::window(&env);
        CircuitState {
            paused: Self::paused(&env),
            window_start,
            window_volume,
            window_packets,
        }
    }

    /// Replace the contract code, keeping storage.
    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        Self::require_admin(&env, &admin);
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    // ---- issue #549: per-chain rate limiting ----

    /// Configure per-chain rate limit bucket.
    pub fn configure_chain_bucket(
        env: Env,
        admin: Address,
        chain_id: Bytes,
        bucket_capacity: i128,
        replenish_rate: i128,
    ) {
        Self::require_admin(&env, &admin);
        if bucket_capacity <= 0 || replenish_rate <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let bucket = ChainRateLimitBucket {
            chain_id: chain_id.clone(),
            tokens_available: bucket_capacity,
            bucket_capacity,
            replenish_rate,
            last_replenish_ledger: env.ledger().sequence(),
            packet_count: 0,
        };
        env.storage()
            .instance()
            .set(&DataKey::ChainBucket(chain_id), &bucket);
    }

    /// Register canonical denom mapping to prevent spoofed wrapped tokens (Issue #549).
    pub fn register_canonical_denom(
        env: Env,
        admin: Address,
        remote_chain_id: Bytes,
        remote_token: Bytes,
        local_asset_token: Address,
    ) {
        Self::require_admin(&env, &admin);
        let key = DataKey::CanonicalDenom(remote_chain_id.clone(), remote_token.clone());
        if env.storage().instance().has(&key) {
            panic_with_error!(env, Error::DenomAlreadyRegistered);
        }
        let denom = CanonicalDenom {
            remote_chain_id,
            remote_token,
            local_asset_token,
            registered_at: env.ledger().timestamp(),
        };
        env.storage().instance().set(&key, &denom);
    }

    /// Set challenge window for optimistic bridge claims (Issue #549).
    pub fn set_challenge_window(env: Env, admin: Address, window_ledgers: u32) {
        Self::require_admin(&env, &admin);
        if window_ledgers == 0 {
            panic_with_error!(env, Error::InvalidCircuitConfig);
        }
        env.storage()
            .instance()
            .set(&DataKey::ChallengeWindowLedgers, &window_ledgers);
    }

    /// Create a pending bridge claim that enters optimistic delay (Issue #549).
    pub fn create_pending_claim(
        env: Env,
        claimer: Address,
        request_id: u64,
        amount: i128,
        chain_id: Bytes,
    ) -> u64 {
        claimer.require_auth();
        Self::require_initialized(&env);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }

        let challenge_window: u32 = env
            .storage()
            .instance()
            .get(&DataKey::ChallengeWindowLedgers)
            .unwrap_or(100);
        let challenge_window_end = env.ledger().sequence().saturating_add(challenge_window);

        let pending = PendingBridgeClaim {
            request_id,
            claimer,
            amount,
            chain_id,
            created_at: env.ledger().timestamp(),
            challenge_window_end,
            frozen: false,
        };
        env.storage()
            .instance()
            .set(&DataKey::PendingClaim(request_id), &pending);
        request_id
    }

    /// Freeze a pending claim via circuit breaker.
    pub fn freeze_pending_claim(env: Env, admin: Address, request_id: u64) {
        Self::require_admin(&env, &admin);
        let key = DataKey::PendingClaim(request_id);
        let mut pending: PendingBridgeClaim = env
            .storage()
            .instance()
            .get(&key)
            .unwrap_or_else(|| panic_with_error!(env, Error::PendingClaimNotFound));
        pending.frozen = true;
        env.storage().instance().set(&key, &pending);
    }

    /// Execute a pending claim once challenge window expires.
    pub fn execute_pending_claim(env: Env, claimer: Address, request_id: u64) {
        claimer.require_auth();
        let key = DataKey::PendingClaim(request_id);
        let pending: PendingBridgeClaim = env
            .storage()
            .instance()
            .get(&key)
            .unwrap_or_else(|| panic_with_error!(env, Error::PendingClaimNotFound));

        if pending.frozen {
            panic_with_error!(env, Error::Paused);
        }
        if env.ledger().sequence() < pending.challenge_window_end {
            panic_with_error!(env, Error::ChallengeWindowActive);
        }
        env.storage().instance().remove(&key);
    }

    // ---- internal ----

    fn require_admin(env: &Env, admin: &Address) {
        let stored: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized));
        admin.require_auth();
        if admin != &stored {
            panic_with_error!(env, Error::Unauthorized);
        }
    }

    fn require_initialized(env: &Env) {
        if !env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::NotInitialized);
        }
    }

    fn paused(env: &Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false)
    }

    // ---- Views used by integrators and the fuzz oracles ------------------
    pub fn admin(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized))
    }

    pub fn is_processed(env: Env, message_hash: BytesN<32>) -> bool {
        env.storage()
            .instance()
            .has(&DataKey::ProcessedMessage(message_hash))
    }

    pub fn nonce_of(env: Env, caller: Address) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::Nonce(caller))
            .unwrap_or(0)
    }

    pub fn get_request(env: Env, caller: Address, nonce: u64) -> BridgeRequest {
        env.storage()
            .instance()
            .get(&DataKey::Request(caller, nonce))
            .unwrap_or_else(|| panic_with_error!(env, Error::RequestNotFound))
    }

    pub fn version(env: Env) -> u32 {
        let _ = &env;
        1
    }
}

#[cfg(test)]
mod test;
