//! Pure risk metrics over periodic return series.
//!
//! These helpers take already-loaded return data and do no I/O. The portfolio
//! route that feeds them (positions, TimescaleDB history, Redis cache, SSE
//! streaming and Monte Carlo VaR) is not part of this module.

/// Historical Value at Risk at `confidence` (for example `0.95`).
///
/// Returns the loss as a non-negative fraction of value. Non-finite returns are
/// ignored. Returns `None` when no finite return is available or the confidence
/// level is outside `(0, 1)`.
pub fn historical_var(returns: &[f64], confidence: f64) -> Option<f64> {
    if !(confidence > 0.0 && confidence < 1.0) {
        return None;
    }
    let mut sorted: Vec<f64> = returns.iter().copied().filter(|r| r.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(|a, b| a.total_cmp(b));
    let index = ((1.0 - confidence) * sorted.len() as f64).floor() as usize;
    let index = index.min(sorted.len() - 1);
    Some((-sorted[index]).max(0.0))
}

/// Annualised Sharpe ratio of periodic returns.
///
/// `risk_free_per_period` is the risk-free return for one period, in the same
/// units as `returns`. `periods_per_year` scales the ratio by `sqrt(periods)`.
/// Returns `None` for fewer than two finite returns or zero sample volatility.
pub fn sharpe_ratio(
    returns: &[f64],
    risk_free_per_period: f64,
    periods_per_year: f64,
) -> Option<f64> {
    let excess: Vec<f64> = returns
        .iter()
        .copied()
        .filter(|r| r.is_finite())
        .map(|r| r - risk_free_per_period)
        .collect();
    let n = excess.len();
    if n < 2 || !(periods_per_year > 0.0) || !periods_per_year.is_finite() {
        return None;
    }
    let mean = excess.iter().sum::<f64>() / n as f64;
    let variance = excess.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1) as f64;
    let sd = variance.sqrt();
    if !sd.is_finite() || sd <= 0.0 {
        return None;
    }
    Some(mean / sd * periods_per_year.sqrt())
}

/// Streaming mean and co-moment accumulator using Welford's online update.
///
/// Observations are one return per asset per period. Memory is `O(d^2)` for
/// `d` assets and does not grow with the number of observations.
#[derive(Debug, Clone)]
pub struct StreamingCorrelation {
    count: u64,
    mean: Vec<f64>,
    comoment: Vec<Vec<f64>>,
}

impl StreamingCorrelation {
    /// Creates an accumulator for `dimensions` assets.
    pub fn new(dimensions: usize) -> Self {
        Self {
            count: 0,
            mean: vec![0.0; dimensions],
            comoment: vec![vec![0.0; dimensions]; dimensions],
        }
    }

    /// Adds one observation vector. Vectors of the wrong length or containing
    /// non-finite values are rejected and return `false`.
    pub fn push(&mut self, observation: &[f64]) -> bool {
        let d = self.mean.len();
        if observation.len() != d || observation.iter().any(|x| !x.is_finite()) {
            return false;
        }
        self.count += 1;
        let n = self.count as f64;
        let previous_mean = self.mean.clone();
        for (m, x) in self.mean.iter_mut().zip(observation) {
            *m += (x - *m) / n;
        }
        for i in 0..d {
            let delta_i = observation[i] - previous_mean[i];
            for j in 0..d {
                self.comoment[i][j] += delta_i * (observation[j] - self.mean[j]);
            }
        }
        true
    }

    /// Number of observations accepted so far.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Pearson correlation matrix. Returns `None` with fewer than two
    /// observations or when any asset has zero variance, since correlation is
    /// undefined in that case.
    pub fn correlation_matrix(&self) -> Option<Vec<Vec<f64>>> {
        if self.count < 2 {
            return None;
        }
        let d = self.mean.len();
        let diag: Vec<f64> = (0..d).map(|i| self.comoment[i][i]).collect();
        if diag.iter().any(|v| !v.is_finite() || *v <= 0.0) {
            return None;
        }
        let mut matrix = vec![vec![0.0; d]; d];
        for i in 0..d {
            for j in 0..d {
                matrix[i][j] = if i == j {
                    1.0
                } else {
                    (self.comoment[i][j] / (diag[i] * diag[j]).sqrt()).clamp(-1.0, 1.0)
                };
            }
        }
        Some(matrix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_var_picks_tail_quantile() {
        let returns = [-0.1, -0.05, 0.0, 0.05, 0.1];
        let var = historical_var(&returns, 0.8).unwrap();
        assert!((var - 0.05).abs() < 1e-12);
    }

    #[test]
    fn historical_var_rejects_empty_and_bad_confidence() {
        assert!(historical_var(&[], 0.95).is_none());
        assert!(historical_var(&[0.1], 1.0).is_none());
    }

    #[test]
    fn sharpe_is_zero_for_zero_mean_excess() {
        let returns = [0.01, -0.01, 0.01, -0.01];
        let sharpe = sharpe_ratio(&returns, 0.0, 252.0).unwrap();
        assert!(sharpe.abs() < 1e-12);
    }

    #[test]
    fn streaming_correlation_of_linear_series_is_one() {
        let mut acc = StreamingCorrelation::new(2);
        for x in [1.0, 2.0, 3.0] {
            assert!(acc.push(&[x, 2.0 * x]));
        }
        let matrix = acc.correlation_matrix().unwrap();
        assert!((matrix[0][1] - 1.0).abs() < 1e-12);
        assert_eq!(matrix[0][0], 1.0);
    }

    #[test]
    fn streaming_correlation_rejects_bad_observations() {
        let mut acc = StreamingCorrelation::new(2);
        assert!(!acc.push(&[1.0]));
        assert!(!acc.push(&[1.0, f64::NAN]));
        assert_eq!(acc.count(), 0);
    }
}
