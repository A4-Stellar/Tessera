//! Deterministic pre-signing policy for Stellar transaction envelopes (#578).
//!
//! Before the signer asks the HSM for a signature, the envelope is decoded and
//! every operation is checked against an explicit allowlist. Anything outside
//! the list is rejected, and the KMS client is never called.
//!
//! Rules are keyed by `(contract_id, function_name)`. Classic operations, fee
//! bump envelopes and legacy v0 envelopes are always rejected: a scheduled job
//! only needs to invoke the contracts it is authorised for.
//!
//! For each allowed call a rule may bound:
//!
//! * `max_amount_per_tx`: the largest `i128` argument at `amount_arg`.
//! * `max_amount_per_window`: the running total of that argument per fixed
//!   one-day window, tracked by [`SpendTracker`]. The caller supplies the clock,
//!   so the check is deterministic in tests.
//! * `destination_allowlist`: the address at `destination_arg` must be one of
//!   the listed strkeys (`G...` account or `C...` contract).
//!
//! The window check and the window update happen under a single lock in
//! [`SigningPolicy::authorize`], so two concurrent signing requests cannot both
//! pass against the same stale total.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use stellar_xdr::curr::{
    HostFunction, InvokeContractArgs, OperationBody, ScAddress, ScVal, TransactionEnvelope,
};
use thiserror::Error;

use super::kms::{KmsClient, KmsSigner, SignerError};

const WINDOW_SECS: u64 = 86_400;

/// One allowed `(contract, function)` pair and its limits.
#[derive(Debug, Clone)]
pub struct PolicyRule {
    /// Contract strkey (`C...`) the call must target.
    pub contract_id: String,
    /// Function name the call must invoke.
    pub function_name: String,
    /// Index into the call arguments that holds the amount (an `i128`), if any.
    pub amount_arg: Option<usize>,
    /// Largest amount allowed in a single transaction.
    pub max_amount_per_tx: Option<i128>,
    /// Largest total amount allowed per one-day window, across transactions.
    pub max_amount_per_window: Option<i128>,
    /// Index into the call arguments that holds the destination address, if any.
    pub destination_arg: Option<usize>,
    /// Strkeys the destination may be. Empty means no destination restriction.
    pub destination_allowlist: HashSet<String>,
}

impl PolicyRule {
    /// A rule for one contract function with no amount or destination limits.
    pub fn new(contract_id: impl Into<String>, function_name: impl Into<String>) -> Self {
        Self {
            contract_id: contract_id.into(),
            function_name: function_name.into(),
            amount_arg: None,
            max_amount_per_tx: None,
            max_amount_per_window: None,
            destination_arg: None,
            destination_allowlist: HashSet::new(),
        }
    }
}

/// A set of rules. Anything not matched by a rule is rejected.
#[derive(Debug, Clone, Default)]
pub struct SigningPolicy {
    rules: Vec<PolicyRule>,
}

/// Why an envelope was refused. Returned before any KMS call.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyViolation {
    #[error("fee bump envelopes are not permitted by the signing policy")]
    FeeBumpNotAllowed,
    #[error("legacy v0 envelopes are not permitted by the signing policy")]
    LegacyEnvelopeNotAllowed,
    #[error("operation {index} is not a contract invocation")]
    NonContractOperation { index: usize },
    #[error("contract {contract} function {function} is not on the allowlist")]
    UnauthorizedCall { contract: String, function: String },
    #[error("argument {index} is missing or has the wrong type for the policy")]
    MalformedArgument { index: usize },
    #[error("amount {amount} exceeds the per-transaction limit {limit}")]
    AmountExceedsTxLimit { amount: i128, limit: i128 },
    #[error("amount {amount} would take the window total to {total}, over the limit {limit}")]
    AmountExceedsWindowLimit { amount: i128, total: i128, limit: i128 },
    #[error("destination {destination} is not on the allowlist")]
    DestinationNotAllowed { destination: String },
    #[error("amount arithmetic overflowed")]
    Overflow,
}

/// Failure from [`KmsSigner::sign_envelope_with_policy`].
#[derive(Debug, Error)]
pub enum PolicySignError {
    /// The envelope broke the policy. The KMS was not called.
    #[error("signing refused by policy: {0}")]
    Policy(#[from] PolicyViolation),
    /// The policy allowed the envelope but signing failed.
    #[error(transparent)]
    Signer(#[from] SignerError),
}

/// Running totals per rule and window. Its lock is what makes
/// [`SigningPolicy::authorize`] atomic across concurrent callers.
#[derive(Debug, Default)]
pub struct SpendTracker {
    windows: Mutex<HashMap<(String, String), (u64, i128)>>,
}

impl SpendTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<(String, String), (u64, i128)>> {
        self.windows.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Total spent by `rule` in the window containing `now_unix`.
    pub fn spent_in_window(&self, rule: &PolicyRule, now_unix: u64) -> i128 {
        spent_locked(&self.lock(), rule, now_unix)
    }
}

fn window_start(now_unix: u64) -> u64 {
    now_unix - (now_unix % WINDOW_SECS)
}

fn rule_key(rule: &PolicyRule) -> (String, String) {
    (rule.contract_id.clone(), rule.function_name.clone())
}

fn spent_locked(
    map: &HashMap<(String, String), (u64, i128)>,
    rule: &PolicyRule,
    now_unix: u64,
) -> i128 {
    match map.get(&rule_key(rule)) {
        Some((window, spent)) if *window == window_start(now_unix) => *spent,
        _ => 0,
    }
}

impl SigningPolicy {
    pub fn new(rules: Vec<PolicyRule>) -> Self {
        Self { rules }
    }

    /// Checks every operation in `envelope` and, only if all pass, adds their
    /// amounts to the window totals in `tracker`. Both steps run under one lock.
    ///
    /// Nothing is recorded when the envelope is refused.
    pub fn authorize(
        &self,
        envelope: &TransactionEnvelope,
        tracker: &SpendTracker,
        now_unix: u64,
    ) -> Result<(), PolicyViolation> {
        let tx = match envelope {
            TransactionEnvelope::Tx(env) => &env.tx,
            TransactionEnvelope::TxFeeBump(_) => return Err(PolicyViolation::FeeBumpNotAllowed),
            TransactionEnvelope::TxV0(_) => return Err(PolicyViolation::LegacyEnvelopeNotAllowed),
        };

        // Pass 1: validate every operation and collect the amounts it adds.
        let mut spends: Vec<(usize, i128)> = Vec::new();
        for (index, op) in tx.operations.iter().enumerate() {
            let args = match &op.body {
                OperationBody::InvokeHostFunction(invoke) => match &invoke.host_function {
                    HostFunction::InvokeContract(args) => args,
                    _ => return Err(PolicyViolation::NonContractOperation { index }),
                },
                _ => return Err(PolicyViolation::NonContractOperation { index }),
            };
            let rule_index = self.matching_rule(args)?;
            if let Some(amount) = check_arguments(&self.rules[rule_index], args)? {
                spends.push((rule_index, amount));
            }
        }

        // Pass 2: window totals, checked and updated under the tracker lock.
        let mut guard = tracker.lock();
        let mut pending: HashMap<usize, i128> = HashMap::new();
        for (rule_index, amount) in spends {
            let entry = pending.entry(rule_index).or_insert(0);
            *entry = entry.checked_add(amount).ok_or(PolicyViolation::Overflow)?;
        }
        for (rule_index, added) in &pending {
            let rule = &self.rules[*rule_index];
            if let Some(limit) = rule.max_amount_per_window {
                let total = spent_locked(&guard, rule, now_unix)
                    .checked_add(*added)
                    .ok_or(PolicyViolation::Overflow)?;
                if total > limit {
                    return Err(PolicyViolation::AmountExceedsWindowLimit {
                        amount: *added,
                        total,
                        limit,
                    });
                }
            }
        }
        for (rule_index, added) in pending {
            let rule = &self.rules[rule_index];
            let window = window_start(now_unix);
            let entry = guard.entry(rule_index_key(rule)).or_insert((window, 0));
            if entry.0 != window {
                *entry = (window, 0);
            }
            entry.1 = entry.1.checked_add(added).ok_or(PolicyViolation::Overflow)?;
        }
        Ok(())
    }

    fn matching_rule(&self, args: &InvokeContractArgs) -> Result<usize, PolicyViolation> {
        let function = function_name(args);
        let contract = match &args.contract_address {
            ScAddress::Contract(hash) => stellar_strkey::Contract(hash.0 .0).to_string(),
            _ => {
                return Err(PolicyViolation::UnauthorizedCall {
                    contract: "<non-contract address>".to_string(),
                    function,
                })
            }
        };
        self.rules
            .iter()
            .position(|r| r.contract_id == contract && r.function_name == function)
            .ok_or(PolicyViolation::UnauthorizedCall { contract, function })
    }
}

fn rule_index_key(rule: &PolicyRule) -> (String, String) {
    rule_key(rule)
}

fn function_name(args: &InvokeContractArgs) -> String {
    String::from_utf8(args.function_name.0.to_vec()).unwrap_or_default()
}

fn account_strkey(address: &ScAddress) -> Option<String> {
    match address {
        ScAddress::Contract(hash) => Some(stellar_strkey::Contract(hash.0 .0).to_string()),
        ScAddress::Account(account) => {
            let stellar_xdr::curr::PublicKey::PublicKeyTypeEd25519(key) = &account.0;
            Some(stellar_strkey::ed25519::PublicKey(key.0).to_string())
        }
        _ => None,
    }
}

/// Reads the amount and destination arguments a rule asks for, and enforces
/// the per-transaction and destination limits. Returns the amount to add to the
/// window total, if the rule has one.
fn check_arguments(
    rule: &PolicyRule,
    args: &InvokeContractArgs,
) -> Result<Option<i128>, PolicyViolation> {
    let mut amount = None;
    if let Some(index) = rule.amount_arg {
        let value = match args.args.get(index) {
            Some(ScVal::I128(parts)) => {
                // Int128Parts is two's complement: hi carries the sign, lo the low 64 bits.
                let hi = i128::from(parts.hi);
                let lo = i128::from(parts.lo);
                hi.checked_mul(1i128 << 64)
                    .and_then(|h| h.checked_add(lo))
                    .ok_or(PolicyViolation::Overflow)?
            }
            _ => return Err(PolicyViolation::MalformedArgument { index }),
        };
        if value < 0 {
            return Err(PolicyViolation::MalformedArgument { index });
        }
        if let Some(limit) = rule.max_amount_per_tx {
            if value > limit {
                return Err(PolicyViolation::AmountExceedsTxLimit { amount: value, limit });
            }
        }
        amount = Some(value);
    }

    if let Some(index) = rule.destination_arg {
        if !rule.destination_allowlist.is_empty() {
            let destination = match args.args.get(index) {
                Some(ScVal::Address(address)) => {
                    account_strkey(address).ok_or(PolicyViolation::MalformedArgument { index })?
                }
                _ => return Err(PolicyViolation::MalformedArgument { index }),
            };
            if !rule.destination_allowlist.contains(&destination) {
                return Err(PolicyViolation::DestinationNotAllowed { destination });
            }
        }
    }

    Ok(amount)
}

impl<C: KmsClient> KmsSigner<C> {
    /// Checks `envelope` against `policy` and records its spend, then signs it.
    /// The KMS client is never called for an envelope the policy refuses.
    pub async fn sign_envelope_with_policy(
        &self,
        policy: &SigningPolicy,
        tracker: &SpendTracker,
        envelope: &TransactionEnvelope,
        network_passphrase: &str,
        now_unix: u64,
    ) -> Result<TransactionEnvelope, PolicySignError> {
        // Spend is recorded before the HSM call. If signing then fails the
        // budget is consumed, which errs on the side of refusing more.
        policy.authorize(envelope, tracker, now_unix)?;
        let signed = self.sign_envelope(envelope, network_passphrase).await?;
        Ok(signed)
    }
}
