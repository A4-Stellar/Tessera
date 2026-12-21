//! Fail-closed guardrails for automated P1 remediation (issue #103).
//! These pure helpers are also used by the chaos tests, so a dry-run and a
//! quorum refusal cannot be accidentally bypassed by a backend implementation.

use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct RemediationLease {
    action: String,
    acquired_at: Instant,
    cooldown: Duration,
}

impl RemediationLease {
    pub fn try_acquire(action: impl Into<String>, last_acquired: Option<Instant>, cooldown: Duration) -> Option<Self> {
        if last_acquired.is_some_and(|at| at.elapsed() < cooldown) { return None; }
        Some(Self { action: action.into(), acquired_at: Instant::now(), cooldown })
    }
    pub fn action(&self) -> &str { &self.action }
    pub fn acquired_at(&self) -> Instant { self.acquired_at }
    pub fn cooldown(&self) -> Duration { self.cooldown }
}

pub fn quorum_allows_action(healthy_replicas: u32, min_available: u32) -> bool {
    healthy_replicas > min_available
}

pub fn should_rollback(error_rate_before: f64, error_rate_after: f64) -> bool {
    error_rate_before > 0.0 && error_rate_after >= error_rate_before * 1.60
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn duplicate_actions_are_locked() {
        let now = Some(Instant::now());
        assert!(RemediationLease::try_acquire("restart", now, Duration::from_secs(300)).is_none());
    }
    #[test] fn quorum_and_rollback_are_fail_closed() {
        assert!(!quorum_allows_action(2, 2));
        assert!(should_rollback(0.01, 0.016));
    }
}
