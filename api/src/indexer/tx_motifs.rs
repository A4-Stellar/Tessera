//! Cross-contract motif detection inside a single transaction (#577).
//!
//! The indexer decodes one [`CallEvent`] per contract invocation, in
//! invocation-tree order. [`detect_motifs`] groups them by transaction and
//! looks for atomic multi-contract patterns:
//!
//! * `FlashLoanAmmLiquidate`: a flash loan, then a swap, then a liquidation, in
//!   that call order.
//! * `WashLoop`: one actor swaps through contract A, then B, then back through
//!   A. The round trip nets to no change in position.
//! * `DepegArb`: two swaps on different contracts that together convert asset X
//!   to Y and back to X.
//!
//! Each match becomes [`MotifEdge`]s linking the calls it used, so
//! `GET /v1/events` and the anomaly detector can show provenance instead of
//! isolated events. The function names that count as each step come from
//! [`MotifConfig`], so they can follow protocol upgrades without a code change.

use std::collections::BTreeMap;

/// One decoded contract invocation within a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallEvent {
    pub tx_hash: String,
    /// Position in the invocation tree, depth-first. Lower runs first.
    pub order: u32,
    pub depth: u32,
    /// Contract strkey (`C...`).
    pub contract: String,
    pub function: String,
    /// Account that authorised the call.
    pub actor: String,
    /// Asset the call takes in, for swap-like calls.
    pub asset_in: Option<String>,
    /// Asset the call hands out, for swap-like calls.
    pub asset_out: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Motif {
    FlashLoanAmmLiquidate,
    WashLoop,
    DepegArb,
}

/// A correlation between two calls in the same transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotifEdge {
    pub tx_hash: String,
    pub motif: Motif,
    pub from_order: u32,
    pub to_order: u32,
    pub from_contract: String,
    pub to_contract: String,
}

/// Function names that play each role. Matching is exact.
#[derive(Debug, Clone, Default)]
pub struct MotifConfig {
    pub flash_loan_functions: Vec<String>,
    pub swap_functions: Vec<String>,
    pub liquidate_functions: Vec<String>,
}

fn is_one_of(function: &str, names: &[String]) -> bool {
    names.iter().any(|n| n == function)
}

/// Detects motifs in every transaction in `events`. Output is ordered by
/// transaction hash and then by motif.
pub fn detect_motifs(events: &[CallEvent], config: &MotifConfig) -> Vec<MotifEdge> {
    let mut by_tx: BTreeMap<&str, Vec<&CallEvent>> = BTreeMap::new();
    for event in events {
        by_tx.entry(event.tx_hash.as_str()).or_default().push(event);
    }

    let mut edges = Vec::new();
    for (tx_hash, mut calls) in by_tx {
        calls.sort_by_key(|c| c.order);
        detect_flash_loan(tx_hash, &calls, config, &mut edges);
        detect_wash_loop(tx_hash, &calls, config, &mut edges);
        detect_depeg_arb(tx_hash, &calls, config, &mut edges);
    }
    edges
}

fn edge(tx: &str, motif: Motif, from: &CallEvent, to: &CallEvent) -> MotifEdge {
    MotifEdge {
        tx_hash: tx.to_string(),
        motif,
        from_order: from.order,
        to_order: to.order,
        from_contract: from.contract.clone(),
        to_contract: to.contract.clone(),
    }
}

/// Flash loan, then a swap, then a liquidation. Only the first complete chain
/// in the transaction is reported.
fn detect_flash_loan(tx: &str, calls: &[&CallEvent], config: &MotifConfig, out: &mut Vec<MotifEdge>) {
    let Some(loan_pos) = calls.iter().position(|c| is_one_of(&c.function, &config.flash_loan_functions)) else {
        return;
    };
    let Some(swap_offset) = calls[loan_pos + 1..]
        .iter()
        .position(|c| is_one_of(&c.function, &config.swap_functions))
    else {
        return;
    };
    let swap_pos = loan_pos + 1 + swap_offset;
    let Some(liq_offset) = calls[swap_pos + 1..]
        .iter()
        .position(|c| is_one_of(&c.function, &config.liquidate_functions))
    else {
        return;
    };
    let liq_pos = swap_pos + 1 + liq_offset;
    out.push(edge(tx, Motif::FlashLoanAmmLiquidate, calls[loan_pos], calls[swap_pos]));
    out.push(edge(tx, Motif::FlashLoanAmmLiquidate, calls[swap_pos], calls[liq_pos]));
}

/// Same actor swaps A, then B, then A again, with B different from A.
fn detect_wash_loop(tx: &str, calls: &[&CallEvent], config: &MotifConfig, out: &mut Vec<MotifEdge>) {
    let swaps: Vec<&CallEvent> = calls
        .iter()
        .copied()
        .filter(|c| is_one_of(&c.function, &config.swap_functions))
        .collect();
    for (i, first) in swaps.iter().enumerate() {
        for (j, middle) in swaps.iter().enumerate().skip(i + 1) {
            if middle.actor != first.actor || middle.contract == first.contract {
                continue;
            }
            for last in swaps.iter().skip(j + 1) {
                if last.actor == first.actor && last.contract == first.contract {
                    out.push(edge(tx, Motif::WashLoop, first, middle));
                    out.push(edge(tx, Motif::WashLoop, middle, last));
                    return;
                }
            }
        }
    }
}

/// Two swaps on different contracts that round-trip X -> Y -> X.
fn detect_depeg_arb(tx: &str, calls: &[&CallEvent], config: &MotifConfig, out: &mut Vec<MotifEdge>) {
    let swaps: Vec<&CallEvent> = calls
        .iter()
        .copied()
        .filter(|c| is_one_of(&c.function, &config.swap_functions))
        .collect();
    for (i, first) in swaps.iter().enumerate() {
        for second in swaps.iter().skip(i + 1) {
            if first.contract == second.contract {
                continue;
            }
            let (Some(in1), Some(out1), Some(in2), Some(out2)) = (
                first.asset_in.as_deref(),
                first.asset_out.as_deref(),
                second.asset_in.as_deref(),
                second.asset_out.as_deref(),
            ) else {
                continue;
            };
            if in1 == out2 && out1 == in2 && in1 != out1 {
                out.push(edge(tx, Motif::DepegArb, first, second));
                return;
            }
        }
    }
}

