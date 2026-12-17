//! Concept-drift monitoring for the anomaly detector (issue #46).
//!
//! Population Stability Index (PSI) compares the binned distribution of a feature in a reference window (the
//! rolling 30 days) with the recent window (the rolling 7 days). PSI above `RETRAIN_PSI_THRESHOLD` means the
//! model has drifted and retraining should be triggered. Attributions return the top contributing features for
//! an anomaly, ranked by magnitude.

/// PSI above this value means the feature distribution has shifted enough to retrain.
pub const RETRAIN_PSI_THRESHOLD: f64 = 0.25;

/// Smoothing added to every bin proportion so an empty bin cannot produce an infinite log ratio.
const EPSILON: f64 = 1e-6;

/// Bins `values` into `bins` equal-width buckets spanning `[lo, hi]`. Values outside the range are clamped.
pub fn equal_width_histogram(values: &[f64], lo: f64, hi: f64, bins: usize) -> Vec<f64> {
    let mut counts = vec![0.0_f64; bins.max(1)];
    if values.is_empty() || !(hi > lo) {
        return counts;
    }
    let width = (hi - lo) / counts.len() as f64;
    for &v in values {
        let clamped = v.clamp(lo, hi);
        let idx = (((clamped - lo) / width) as usize).min(counts.len() - 1);
        counts[idx] += 1.0;
    }
    let total = values.len() as f64;
    counts.iter().map(|c| c / total).collect()
}

/// PSI between two binned distributions (each a vector of proportions summing to about 1).
/// Returns `None` when the bin counts differ, since the two windows are not comparable.
pub fn population_stability_index(expected: &[f64], actual: &[f64]) -> Option<f64> {
    if expected.len() != actual.len() || expected.is_empty() {
        return None;
    }
    let psi = expected
        .iter()
        .zip(actual)
        .map(|(e, a)| {
            let e = e.max(0.0) + EPSILON;
            let a = a.max(0.0) + EPSILON;
            (a - e) * (a / e).ln()
        })
        .sum();
    Some(psi)
}

/// Whether a PSI value means the model should be retrained.
pub fn needs_retraining(psi: f64) -> bool {
    psi > RETRAIN_PSI_THRESHOLD
}

/// The `count` features with the largest absolute contribution, ranked by magnitude. Ties keep input order.
pub fn top_attributions(contributions: &[(&str, f64)], count: usize) -> Vec<(String, f64)> {
    let mut ranked: Vec<(String, f64)> = contributions.iter().map(|(name, v)| ((*name).to_string(), *v)).collect();
    ranked.sort_by(|a, b| b.1.abs().partial_cmp(&a.1.abs()).unwrap_or(std::cmp::Ordering::Equal));
    ranked.truncate(count);
    ranked
}

use std::collections::VecDeque;

/// Reference window (the rolling 30 days) and recent window (the rolling 7 days), in seconds.
pub const DRIFT_REFERENCE_SECS: u64 = 30 * 86_400;
pub const DRIFT_RECENT_SECS: u64 = 7 * 86_400;
pub const DRIFT_BINS: usize = 10;

/// Result of one drift evaluation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DriftReport {
    pub psi: f64,
    pub retrain: bool,
}

/// Rolling feature samples for drift monitoring. Samples older than the reference window are dropped.
#[derive(Debug, Default)]
pub struct DriftMonitor {
    samples: VecDeque<(u64, f64)>,
}

impl DriftMonitor {
    pub fn record(&mut self, timestamp: u64, value: f64) {
        if value.is_finite() {
            self.samples.push_back((timestamp, value));
        }
    }

    /// Compares the recent window with the reference window ending at `now`. Publishes the PSI on the
    /// `tessera_anomaly_model_drift` gauge. Returns `None` until both windows have data.
    pub fn evaluate(&mut self, now: u64) -> Option<DriftReport> {
        let reference_start = now.saturating_sub(DRIFT_REFERENCE_SECS);
        while self.samples.front().is_some_and(|(ts, _)| *ts < reference_start) {
            self.samples.pop_front();
        }
        let recent_start = now.saturating_sub(DRIFT_RECENT_SECS);
        let reference: Vec<f64> = self.samples.iter().map(|(_, v)| *v).collect();
        let recent: Vec<f64> = self.samples.iter().filter(|(ts, _)| *ts >= recent_start).map(|(_, v)| *v).collect();
        if reference.len() < DRIFT_BINS || recent.is_empty() {
            return None;
        }
        let lo = reference.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = reference.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let expected = equal_width_histogram(&reference, lo, hi, DRIFT_BINS);
        let actual = equal_width_histogram(&recent, lo, hi, DRIFT_BINS);
        let psi = population_stability_index(&expected, &actual)?;
        metrics::gauge!("tessera_anomaly_model_drift").set(psi);
        if needs_retraining(psi) {
            tracing::warn!(psi, "feature drift above threshold: retraining requested");
        }
        Some(DriftReport { psi, retrain: needs_retraining(psi) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_distributions_have_zero_psi() {
        let h = equal_width_histogram(&[0.1, 0.2, 0.8, 0.9], 0.0, 1.0, 4);
        let psi = population_stability_index(&h, &h).unwrap();
        assert!(psi.abs() < 1e-9);
        assert!(!needs_retraining(psi));
    }

    #[test]
    fn regime_shift_triggers_retraining() {
        let reference: Vec<f64> = (0..1000).map(|i| (i % 100) as f64 / 100.0 * 0.5).collect();
        let recent: Vec<f64> = (0..1000).map(|i| 0.5 + (i % 100) as f64 / 100.0 * 0.5).collect();
        let e = equal_width_histogram(&reference, 0.0, 1.0, 10);
        let a = equal_width_histogram(&recent, 0.0, 1.0, 10);
        let psi = population_stability_index(&e, &a).unwrap();
        assert!(needs_retraining(psi), "psi {psi} should exceed {RETRAIN_PSI_THRESHOLD}");
    }

    #[test]
    fn mismatched_bins_are_not_comparable() {
        assert!(population_stability_index(&[0.5, 0.5], &[1.0]).is_none());
    }

    #[test]
    fn attributions_are_top_three_by_magnitude() {
        let top = top_attributions(
            &[("velocity_zscore", 0.2), ("concentration_delta", -0.9), ("jurisdiction_entropy", 0.5), ("other", 0.1)],
            3,
        );
        let names: Vec<&str> = top.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["concentration_delta", "jurisdiction_entropy", "velocity_zscore"]);
    }
}
