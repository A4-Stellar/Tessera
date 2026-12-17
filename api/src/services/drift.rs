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
