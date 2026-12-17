//! Multi-RPC quorum, adaptive hedging and ledger gap detection (#576).
//!
//! * [`quorum_hash`] returns the ledger hash that at least `k` providers agree
//!   on. A divergent or stale node cannot change the result on its own.
//! * [`hedge_delay`] derives the stagger between providers from recent
//!   latencies (p95), so a slow first provider does not hold up the request.
//! * [`QuorumClient::ledger_hash`] launches providers in staggered order and
//!   returns as soon as `k` of them agree. Remaining requests are aborted.
//! * [`ProviderScore`] tracks each provider's success rate, and
//!   [`ProviderScore::should_demote`] says when a lagging node should be taken
//!   out of the rotation.
//! * [`find_gaps`] lists ledger ranges that were never seen, for the replay
//!   queue. Repair runs beside live head polling, not in its path.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;

use super::rpc_client::RpcClient;

const LATENCY_WINDOW: usize = 128;

/// A provider needs this many answered requests before it can be demoted.
const DEMOTE_MIN_SAMPLES: u32 = 20;
/// Below this success rate a provider is demoted.
const DEMOTE_MIN_RELIABILITY: f64 = 0.5;
/// A provider lagging the head by more than this many ledgers is demoted.
const DEMOTE_MAX_LAG: u32 = 5;

/// Splits inclusive gap ranges into batches of at most `max_batch` ledgers, so
/// repair runs as bounded replay jobs and never holds up live head polling.
/// A `max_batch` of zero is treated as one.
pub fn plan_repairs(gaps: &[(u32, u32)], max_batch: u32) -> Vec<(u32, u32)> {
    let batch = max_batch.max(1);
    let mut plan = Vec::new();
    for &(lo, hi) in gaps {
        if lo > hi {
            continue;
        }
        let mut start = lo;
        loop {
            let end = start.saturating_add(batch - 1).min(hi);
            plan.push((start, end));
            if end >= hi {
                break;
            }
            start = end + 1;
        }
    }
    plan
}

/// Returns the hash that at least `k` responses agree on, if any.
///
/// With `k = 0` there is no quorum by definition, so this returns `None`.
pub fn quorum_hash(responses: &[[u8; 32]], k: usize) -> Option<[u8; 32]> {
    if k == 0 {
        return None;
    }
    let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
    for hash in responses {
        *counts.entry(*hash).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .find(|(_, count)| *count >= k)
        .map(|(hash, _)| hash)
}

/// The 95th-percentile latency from `latencies`, clamped to `[floor, ceil]`.
/// With no samples yet, the floor is used.
pub fn hedge_delay(latencies: &[Duration], floor: Duration, ceil: Duration) -> Duration {
    if latencies.is_empty() {
        return floor;
    }
    let mut sorted = latencies.to_vec();
    sorted.sort();
    let rank = ((sorted.len() as f64) * 0.95).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index].clamp(floor, ceil)
}

/// Ledger sequence ranges in `[lo, hi]` that are absent from `seen`.
///
/// `seen` need not be sorted or de-duplicated. Returned ranges are inclusive
/// and in ascending order.
pub fn find_gaps(seen: &[u32], lo: u32, hi: u32) -> Vec<(u32, u32)> {
    if lo > hi {
        return Vec::new();
    }
    let mut present: Vec<u32> = seen.iter().copied().filter(|s| *s >= lo && *s <= hi).collect();
    present.sort_unstable();
    present.dedup();

    let mut gaps = Vec::new();
    let mut expected = lo;
    for sequence in present {
        if sequence > expected {
            gaps.push((expected, sequence - 1));
        }
        expected = sequence + 1;
    }
    if expected <= hi {
        gaps.push((expected, hi));
    }
    gaps
}

/// Success and failure counts for one provider, used to rank and demote it.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct ProviderScore {
    pub successes: u32,
    pub failures: u32,
    /// Most recent observed ledger lag behind the highest ledger any provider reported.
    pub lag: u32,
}

impl ProviderScore {
    /// Fraction of requests that succeeded, or `1.0` before any request.
    pub fn reliability(&self) -> f64 {
        let total = self.successes + self.failures;
        if total == 0 {
            return 1.0;
        }
        f64::from(self.successes) / f64::from(total)
    }

    /// True when a provider has enough history and is either unreliable or
    /// lagging by more than `max_lag` ledgers.
    pub fn should_demote(&self, min_samples: u32, min_reliability: f64, max_lag: u32) -> bool {
        let total = self.successes + self.failures;
        if total < min_samples {
            return false;
        }
        self.reliability() < min_reliability || self.lag > max_lag
    }
}

/// Hedged, quorum-checked ledger hash lookups across several providers.
pub(crate) struct QuorumClient {
    providers: Vec<Arc<RpcClient>>,
    scores: Mutex<Vec<ProviderScore>>,
    quorum: usize,
    latencies: Mutex<VecDeque<Duration>>,
    hedge_floor: Duration,
    hedge_ceil: Duration,
}

impl QuorumClient {
    /// `quorum` is the number of providers that must agree (k in k-of-N).
    pub(crate) fn new(
        providers: Vec<Arc<RpcClient>>,
        quorum: usize,
        hedge_floor: Duration,
        hedge_ceil: Duration,
    ) -> Self {
        Self {
            scores: Mutex::new(vec![ProviderScore::default(); providers.len()]),
            providers,
            quorum,
            latencies: Mutex::new(VecDeque::with_capacity(LATENCY_WINDOW)),
            hedge_floor,
            hedge_ceil,
        }
    }

    fn current_hedge_delay(&self) -> Duration {
        let samples: Vec<Duration> = match self.latencies.lock() {
            Ok(guard) => guard.iter().copied().collect(),
            Err(_) => Vec::new(),
        };
        hedge_delay(&samples, self.hedge_floor, self.hedge_ceil)
    }

    fn record_latency(&self, latency: Duration) {
        if let Ok(mut guard) = self.latencies.lock() {
            if guard.len() == LATENCY_WINDOW {
                guard.pop_front();
            }
            guard.push_back(latency);
        }
    }

    /// Provider indices to query: every provider not demoted. If fewer than
    /// `quorum` remain, all providers are queried so quorum stays reachable.
    fn active_indices(&self) -> Vec<usize> {
        let scores: Vec<ProviderScore> = match self.scores.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => Vec::new(),
        };
        let active: Vec<usize> = (0..self.providers.len())
            .filter(|index| {
                !scores.get(*index).is_some_and(|score| {
                    score.should_demote(DEMOTE_MIN_SAMPLES, DEMOTE_MIN_RELIABILITY, DEMOTE_MAX_LAG)
                })
            })
            .collect();
        if active.len() >= self.quorum {
            active
        } else {
            (0..self.providers.len()).collect()
        }
    }

    fn record_outcome(&self, index: usize, succeeded: bool) {
        if let Ok(mut scores) = self.scores.lock() {
            if let Some(score) = scores.get_mut(index) {
                if succeeded {
                    score.successes += 1;
                } else {
                    score.failures += 1;
                }
            }
        }
    }

    /// Current score for each provider, in configured order.
    pub(crate) fn provider_scores(&self) -> Vec<ProviderScore> {
        match self.scores.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => Vec::new(),
        }
    }

    /// Returns the ledger hash for `sequence` once `quorum` providers agree.
    ///
    /// Provider slot `i` is launched `i * hedge_delay` after the first, so the
    /// first answer usually wins without waiting for every provider. Demoted
    /// providers are skipped unless too few remain for a quorum.
    pub(crate) async fn ledger_hash(&self, sequence: u32) -> Result<[u8; 32], String> {
        if self.providers.is_empty() {
            return Err("no RPC providers configured".to_string());
        }
        let active = self.active_indices();
        let delay = self.current_hedge_delay();
        let mut tasks = JoinSet::new();
        for (slot, &index) in active.iter().enumerate() {
            let provider = Arc::clone(&self.providers[index]);
            let offset = delay.saturating_mul(slot as u32);
            tasks.spawn(async move {
                tokio::time::sleep(offset).await;
                let started = Instant::now();
                let result = provider.ledger_hash(sequence).await.map_err(|e| e.to_string());
                (index, started.elapsed(), result)
            });
        }

        let mut hashes = Vec::new();
        let mut failures = 0usize;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((index, latency, Ok(hash))) => {
                    self.record_outcome(index, true);
                    self.record_latency(latency);
                    hashes.push(hash);
                    if let Some(agreed) = quorum_hash(&hashes, self.quorum) {
                        tasks.abort_all();
                        return Ok(agreed);
                    }
                }
                Ok((index, _, Err(_))) => {
                    self.record_outcome(index, false);
                    failures += 1;
                }
                Err(_) => failures += 1,
            }
            if hashes.len() + failures == active.len() {
                break;
            }
        }
        Err(format!(
            "no quorum for ledger {sequence}: {} of {} queried providers answered, need {} in agreement",
            hashes.len(),
            active.len(),
            self.quorum
        ))
    }
}

