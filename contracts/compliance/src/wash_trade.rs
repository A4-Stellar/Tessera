//! Wash-trade and circular self-transfer detection (issue #537).
//!
//! Maintains a bounded ring-buffer of recent outbound counter-party transfer
//! hashes per account in `TemporaryStorage` with configurable cooldown ledgers.
//! Detects and flags/blocks 1-hop self-transfers, 2-hop (`A -> B -> A`), and
//! 3-hop (`A -> B -> C -> A`) reciprocal cycles within the cooldown window
//! while exempting whitelisted `amm`, `orderbook`, and `settlement` contracts.

use soroban_sdk::{
    contracttype, panic_with_error, xdr::ToXdr, Address, Bytes, BytesN, Env, Symbol, Vec,
};

use crate::Error;

pub const DEFAULT_RING_CAPACITY: u32 = 16;
pub const MAX_RING_CAPACITY: u32 = 32;
const MIN_TEMP_TTL: u32 = 100;

/// Categories of whitelisted infrastructure contracts exempt from circular
/// transfer detection so legitimate routing produces zero false positives.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExemptContractKind {
    Amm,
    Orderbook,
    Settlement,
}

/// Configuration for the wash-trade and circular self-transfer detector.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WashTradeConfig {
    /// Reciprocal transfer lookback window in ledgers. `0` disables detection.
    pub cooldown_ledgers: u32,
    /// Maximum number of recent outbound transfer hops retained per account.
    /// Must be in `1..=MAX_RING_CAPACITY` when `cooldown_ledgers > 0`.
    pub ring_capacity: u32,
    /// When `true`, detected circular transfers are blocked (`false` return).
    /// When `false`, transfers are flagged via `SuspiciousFlowDetected` only.
    pub block_on_detect: bool,
}

/// Single entry in an account's bounded outbound transfer ring-buffer.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferHop {
    /// Domain-separated SHA-256 hash of `(sender, counterparty)`.
    pub counterparty_hash: BytesN<32>,
    /// Counterparty address of the outbound transfer (used for 3-hop cycle tracing).
    pub counterparty: Address,
    /// Ledger sequence number when the transfer was recorded.
    pub ledger: u32,
    /// Transfer amount recorded for auditability.
    pub amount: i128,
}

/// Bounded ring-buffer stored in `TemporaryStorage` per account.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct TransferRingBuffer {
    entries: Vec<TransferHop>,
    head: u32,
    capacity: u32,
}

/// Structured event payload emitted when a wash-trade or circular self-transfer
/// is detected. Consumed by `api/src/services/anomaly_detector.rs`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuspiciousFlowDetected {
    pub from: Address,
    pub to: Address,
    pub amount: i128,
    pub hop_count: u32,
    pub cycle_hash: BytesN<32>,
    pub ledger: u32,
    pub blocked: bool,
}

#[contracttype]
#[derive(Clone)]
pub(crate) enum WashTradeDataKey {
    Config,
    Exempt(Address),
    OutboundRing(Address),
}

pub(crate) fn get_config(env: &Env) -> WashTradeConfig {
    env.storage()
        .instance()
        .get(&WashTradeDataKey::Config)
        .unwrap_or(WashTradeConfig {
            cooldown_ledgers: 0,
            ring_capacity: DEFAULT_RING_CAPACITY,
            block_on_detect: true,
        })
}

pub(crate) fn set_config(env: &Env, config: WashTradeConfig) {
    if config.cooldown_ledgers > 0
        && (config.ring_capacity == 0 || config.ring_capacity > MAX_RING_CAPACITY)
    {
        panic_with_error!(env, Error::WashTradeConfigInvalid);
    }
    env.storage()
        .instance()
        .set(&WashTradeDataKey::Config, &config);
}

pub(crate) fn set_exempt(env: &Env, contract: &Address, kind: ExemptContractKind) {
    env.storage()
        .instance()
        .set(&WashTradeDataKey::Exempt(contract.clone()), &kind);
}

pub(crate) fn remove_exempt(env: &Env, contract: &Address) {
    env.storage()
        .instance()
        .remove(&WashTradeDataKey::Exempt(contract.clone()));
}

pub(crate) fn get_exempt_kind(env: &Env, contract: &Address) -> Option<ExemptContractKind> {
    env.storage()
        .instance()
        .get(&WashTradeDataKey::Exempt(contract.clone()))
}

pub(crate) fn is_exempt(env: &Env, contract: &Address) -> bool {
    env.storage()
        .instance()
        .has(&WashTradeDataKey::Exempt(contract.clone()))
}

pub(crate) fn get_ring_entries(env: &Env, account: &Address) -> Vec<TransferHop> {
    load_ring(env, account)
        .map(|r| r.entries)
        .unwrap_or_else(|| Vec::new(env))
}

/// Check whether `from -> to` forms a 1-hop self-transfer, 2-hop (`A -> B -> A`),
/// or 3-hop (`A -> B -> C -> A`) cycle within the configured cooldown window,
/// record the transfer in `from`'s bounded ring-buffer if allowed, and emit
/// `SuspiciousFlowDetected` when a cycle is found.
///
/// Returns `true` if the transfer is permitted, or `false` if blocked.
pub(crate) fn check_and_record(
    env: &Env,
    from: &Address,
    to: &Address,
    amount: i128,
) -> bool {
    let config = get_config(env);
    if config.cooldown_ledgers == 0 {
        return true;
    }

    // Whitelisted AMM, orderbook, and settlement contracts are exempt so
    // legitimate liquidity routing never triggers false positives.
    if is_exempt(env, from) || is_exempt(env, to) {
        return true;
    }

    let now = env.ledger().sequence();
    let cooldown = config.cooldown_ledgers;

    // 1. Direct self-transfer (1-hop).
    if from == to {
        let cycle_hash = compute_cycle_hash(env, from, to, None, 1);
        emit_suspicious_flow(env, from, to, amount, 1, cycle_hash, now, config.block_on_detect);
        return !config.block_on_detect;
    }

    // 2. Check for 2-hop reciprocal transfer (`to -> from` within cooldown)
    //    and 3-hop cycle (`to -> mid -> from` within cooldown).
    if let Some(to_ring) = load_ring(env, to) {
        let rev_hash = compute_counterparty_hash(env, to, from);
        for hop in to_ring.entries.iter() {
            if now.saturating_sub(hop.ledger) <= cooldown && hop.counterparty_hash == rev_hash {
                let cycle_hash = compute_cycle_hash(env, from, to, None, 2);
                emit_suspicious_flow(
                    env,
                    from,
                    to,
                    amount,
                    2,
                    cycle_hash,
                    now,
                    config.block_on_detect,
                );
                if config.block_on_detect {
                    return false;
                }
                record_hop(env, from, to, amount, now, &config);
                return true;
            }
        }

        // 3-hop cycle: `to` recently sent to `mid`, and `mid` subsequently
        // sent to `from`, all within `cooldown_ledgers`.
        let mut checked_mids: Vec<Address> = Vec::new(env);
        for hop1 in to_ring.entries.iter() {
            if now.saturating_sub(hop1.ledger) > cooldown {
                continue;
            }
            let mid = hop1.counterparty.clone();
            if mid == *from || mid == *to || is_exempt(env, &mid) {
                continue;
            }
            if checked_mids.iter().any(|m| m == mid) {
                continue;
            }
            checked_mids.push_back(mid.clone());

            if let Some(mid_ring) = load_ring(env, &mid) {
                let leg2_hash = compute_counterparty_hash(env, &mid, from);
                for hop2 in mid_ring.entries.iter() {
                    if now.saturating_sub(hop2.ledger) <= cooldown
                        && hop2.ledger >= hop1.ledger
                        && hop2.counterparty_hash == leg2_hash
                    {
                        let cycle_hash = compute_cycle_hash(env, from, to, Some(&mid), 3);
                        emit_suspicious_flow(
                            env,
                            from,
                            to,
                            amount,
                            3,
                            cycle_hash,
                            now,
                            config.block_on_detect,
                        );
                        if config.block_on_detect {
                            return false;
                        }
                        record_hop(env, from, to, amount, now, &config);
                        return true;
                    }
                }
            }
        }
    }

    record_hop(env, from, to, amount, now, &config);
    true
}

fn load_ring(env: &Env, account: &Address) -> Option<TransferRingBuffer> {
    env.storage()
        .temporary()
        .get(&WashTradeDataKey::OutboundRing(account.clone()))
}

fn record_hop(
    env: &Env,
    from: &Address,
    to: &Address,
    amount: i128,
    ledger: u32,
    config: &WashTradeConfig,
) {
    let cap = config.ring_capacity.clamp(1, MAX_RING_CAPACITY);
    let key = WashTradeDataKey::OutboundRing(from.clone());
    let mut ring = load_ring(env, from).unwrap_or(TransferRingBuffer {
        entries: Vec::new(env),
        head: 0,
        capacity: cap,
    });

    // If capacity was shrunk since last write, trim oldest entries.
    if ring.capacity != cap {
        while ring.entries.len() > cap {
            ring.entries.remove(0);
        }
        ring.capacity = cap;
        ring.head = ring.entries.len() % cap;
    }

    let hop = TransferHop {
        counterparty_hash: compute_counterparty_hash(env, from, to),
        counterparty: to.clone(),
        ledger,
        amount,
    };

    if ring.entries.len() < cap {
        ring.entries.push_back(hop);
        ring.head = ring.entries.len() % cap;
    } else {
        let idx = ring.head % cap;
        ring.entries.set(idx, hop);
        ring.head = (idx + 1) % cap;
    }

    let ttl = config.cooldown_ledgers.saturating_add(MIN_TEMP_TTL);
    env.storage().temporary().set(&key, &ring);
    env.storage().temporary().extend_ttl(&key, ttl, ttl);
}

pub(crate) fn compute_counterparty_hash(env: &Env, from: &Address, to: &Address) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, b"TESSERA_WASH_HOP_V1");
    preimage.append(&from.clone().to_xdr(env));
    preimage.append(&to.clone().to_xdr(env));
    env.crypto().sha256(&preimage).into()
}

fn compute_cycle_hash(
    env: &Env,
    from: &Address,
    to: &Address,
    mid: Option<&Address>,
    hop_count: u32,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, b"TESSERA_WASH_CYCLE_V1");
    preimage.append(&Bytes::from_array(env, &hop_count.to_be_bytes()));
    preimage.append(&from.clone().to_xdr(env));
    preimage.append(&to.clone().to_xdr(env));
    if let Some(m) = mid {
        preimage.append(&m.clone().to_xdr(env));
    }
    env.crypto().sha256(&preimage).into()
}

#[allow(deprecated)]
fn emit_suspicious_flow(
    env: &Env,
    from: &Address,
    to: &Address,
    amount: i128,
    hop_count: u32,
    cycle_hash: BytesN<32>,
    ledger: u32,
    blocked: bool,
) {
    let payload = SuspiciousFlowDetected {
        from: from.clone(),
        to: to.clone(),
        amount,
        hop_count,
        cycle_hash,
        ledger,
        blocked,
    };
    env.events().publish(
        (
            Symbol::new(env, "SuspiciousFlowDetected"),
            from.clone(),
            to.clone(),
        ),
        payload,
    );
}
