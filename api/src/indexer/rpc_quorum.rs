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

    /// Returns the ledger hash for `sequence` once `quorum` providers agree.
    ///
    /// Provider `i` is launched `i * hedge_delay` after the first, so the
    /// first answer usually wins without waiting for every provider.
    pub(crate) async fn ledger_hash(&self, sequence: u32) -> Result<[u8; 32], String> {
        if self.providers.is_empty() {
            return Err("no RPC providers configured".to_string());
        }
        let delay = self.current_hedge_delay();
        let mut tasks = JoinSet::new();
        for (index, provider) in self.providers.iter().enumerate() {
            let provider = Arc::clone(provider);
            let offset = delay.saturating_mul(index as u32);
            tasks.spawn(async move {
                tokio::time::sleep(offset).await;
                let started = Instant::now();
                let result = provider.ledger_hash(sequence).await.map_err(|e| e.to_string());
                (started.elapsed(), result)
            });
        }

        let mut hashes = Vec::new();
        let mut failures = 0usize;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((latency, Ok(hash))) => {
                    self.record_latency(latency);
                    hashes.push(hash);
                    if let Some(agreed) = quorum_hash(&hashes, self.quorum) {
                        tasks.abort_all();
                        return Ok(agreed);
                    }
                }
                Ok((_, Err(_))) | Err(_) => failures += 1,
            }
            if hashes.len() + failures == self.providers.len() {
                break;
            }
        }
        Err(format!(
            "no quorum for ledger {sequence}: {} of {} providers answered, need {} in agreement",
            hashes.len(),
            self.providers.len(),
            self.quorum
        ))
    }
}

