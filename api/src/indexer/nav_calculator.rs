use sha2::{Digest, Sha256};

#[expect(
    dead_code,
    reason = "The NAV placeholder is not wired into the indexer yet."
)]
pub fn calculate_nav(_asset_id: &str) -> f64 {
    100.0 // mock value
}

pub const DIVIDEND_LEAF_DOMAIN: &[u8; 24] = b"tessera-dividend-leaf-v1";
pub const DIVIDEND_NODE_DOMAIN: &[u8; 24] = b"tessera-dividend-node-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DividendLeaf {
    pub distribution_id: u64,
    pub leaf_index: u32,
    pub holder_key: [u8; 32],
    pub entitlement: i128,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DividendMerkleTree {
    pub root: [u8; 32],
    pub proofs: Vec<Vec<[u8; 32]>>,
}

pub fn dividend_leaf_hash(leaf: &DividendLeaf) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DIVIDEND_LEAF_DOMAIN);
    hasher.update(leaf.distribution_id.to_be_bytes());
    hasher.update(leaf.leaf_index.to_be_bytes());
    hasher.update(leaf.holder_key);
    hasher.update(leaf.entitlement.to_be_bytes());
    hasher.finalize().into()
}

pub fn dividend_node_hash(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DIVIDEND_NODE_DOMAIN);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

pub fn build_dividend_merkle_tree(
    distribution_id: u64,
    entitlements: &[([u8; 32], i128)],
) -> DividendMerkleTree {
    assert!(!entitlements.is_empty(), "empty dividend tree");

    let mut levels: Vec<Vec<[u8; 32]>> = Vec::new();
    let mut level: Vec<[u8; 32]> = entitlements
        .iter()
        .enumerate()
        .map(|(index, (holder_key, entitlement))| {
            dividend_leaf_hash(&DividendLeaf {
                distribution_id,
                leaf_index: index as u32,
                holder_key: *holder_key,
                entitlement: *entitlement,
            })
        })
        .collect();
    levels.push(level.clone());

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut index = 0;
        while index < level.len() {
            if index + 1 < level.len() {
                next.push(dividend_node_hash(level[index], level[index + 1]));
            } else {
                next.push(level[index]);
            }
            index += 2;
        }
        level = next;
        levels.push(level.clone());
    }

    let mut proofs = Vec::with_capacity(entitlements.len());
    for leaf_index in 0..entitlements.len() as u32 {
        let mut siblings = Vec::new();
        let mut index = leaf_index;
        for level in levels.iter().take(levels.len() - 1) {
            let sibling = index ^ 1;
            if (sibling as usize) < level.len() {
                siblings.push(level[sibling as usize]);
            }
            index /= 2;
        }
        proofs.push(siblings);
    }

    DividendMerkleTree {
        root: level[0],
        proofs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dividend_merkle_golden_vector_matches_contract() {
        let tree = build_dividend_merkle_tree(0, &[([1u8; 32], 120), ([2u8; 32], 80)]);
        assert_eq!(
            tree.root,
            [
                0xd4, 0x24, 0x9b, 0xc0, 0x24, 0xe1, 0x93, 0x72, 0x78, 0x70, 0xf9, 0xf2, 0xa8, 0xf2,
                0xbf, 0x6b, 0xb3, 0x24, 0x78, 0xce, 0xf8, 0x43, 0x31, 0xb5, 0x18, 0xa4, 0xb5, 0x76,
                0x05, 0x2c, 0xc0, 0xcf,
            ]
        );
        assert_eq!(
            tree.proofs[0],
            vec![[
                0xaa, 0xc9, 0xc9, 0xfd, 0xd1, 0x0d, 0x1c, 0xd1, 0x77, 0xaf, 0xb4, 0x5e, 0xe1, 0xe9,
                0xe2, 0x89, 0x1b, 0x04, 0x75, 0xf3, 0x64, 0xa8, 0x6d, 0x9b, 0x51, 0x54, 0xe6, 0xba,
                0x10, 0x6d, 0x58, 0x62,
            ]]
        );
        assert_eq!(
            tree.proofs[1],
            vec![[
                0xde, 0xa0, 0xbf, 0x2a, 0x93, 0xb7, 0x1c, 0x52, 0xd5, 0xbc, 0x87, 0xa0, 0x5b, 0xd8,
                0x41, 0xf2, 0xfc, 0xd2, 0x44, 0x66, 0xc2, 0x93, 0xa4, 0xea, 0xe5, 0x4e, 0x38, 0x45,
                0xf1, 0xbe, 0xc1, 0x09,
            ]]
        );
    }
}

// ── NAV aggregation (issue #456) ──────────────────────────────────────────

/// Decimal places of the fixed-point NAV representation (`price * 10^7`),
/// matching the Stellar 7-decimal amount convention used on-chain.
pub const NAV_SCALE: u32 = 7;

/// Maximum tolerated move between consecutive NAVs before an alert fires: 5 %.
pub const NAV_DEVIATION_ALERT_BPS: i128 = 500;

/// One oracle quote for a single underlying RWA asset.
#[allow(dead_code)] // not yet wired into the indexer
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OraclePrice {
    /// Oracle identifier, e.g. `"stellar_dex_twap"`, `"pyth"`, `"band"`.
    pub source: &'static str,
    /// Price in fixed point with [`NAV_SCALE`] decimals.
    pub price: i128,
    /// Relative weight; zero-weight quotes are ignored.
    pub weight: u32,
    /// Unix seconds of the oracle's last update.
    pub updated_at: u64,
}

/// Result of one NAV aggregation pass.
#[allow(dead_code)] // not yet wired into the indexer
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavResult {
    /// Fresh NAV when `status` is [`NavStatus::Fresh`]; the last known NAV
    /// (possibly `None`) when stale.
    pub nav: Option<i128>,
    pub status: NavStatus,
    /// Oracles excluded for staleness; callers emit `OracleStaleness` for each.
    pub stale_sources: Vec<&'static str>,
}

#[allow(dead_code)] // not yet wired into the indexer
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavStatus {
    Fresh,
    Stale,
}

/// Compute a weighted-average NAV from fresh oracle quotes.
///
/// * Quotes older than `max_staleness_seconds` are excluded and reported in
///   `stale_sources`.
/// * If fewer than `min_oracles` fresh quotes remain (or arithmetic would
///   overflow), the result is [`NavStatus::Stale`] and carries
///   `last_known` instead of a new value.
#[allow(dead_code)] // not yet wired into the indexer
pub fn aggregate_nav(
    prices: &[OraclePrice],
    now: u64,
    max_staleness_seconds: u64,
    min_oracles: usize,
    last_known: Option<i128>,
) -> NavResult {
    let mut stale_sources = Vec::new();
    let mut weighted_sum: i128 = 0;
    let mut total_weight: i128 = 0;
    let mut fresh_count = 0usize;
    let mut overflow = false;

    for quote in prices.iter().filter(|q| q.weight > 0) {
        if now.saturating_sub(quote.updated_at) > max_staleness_seconds {
            stale_sources.push(quote.source);
            continue;
        }
        fresh_count += 1;
        let weight = i128::from(quote.weight);
        match quote.price.checked_mul(weight) {
            Some(term) => match weighted_sum.checked_add(term) {
                Some(sum) => weighted_sum = sum,
                None => overflow = true,
            },
            None => overflow = true,
        }
        total_weight += weight;
    }

    if fresh_count < min_oracles || fresh_count == 0 || overflow {
        return NavResult {
            nav: last_known,
            status: NavStatus::Stale,
            stale_sources,
        };
    }

    NavResult {
        nav: Some(weighted_sum / total_weight),
        status: NavStatus::Fresh,
        stale_sources,
    }
}

/// True when `next` differs from `previous` by more than
/// [`NAV_DEVIATION_ALERT_BPS`] basis points of `previous`.
#[allow(dead_code)] // not yet wired into the indexer
pub fn nav_deviation_exceeds_alert(previous: i128, next: i128) -> bool {
    if previous == 0 {
        return next != 0;
    }
    let diff = next.checked_sub(previous).and_then(i128::checked_abs);
    match diff.and_then(|d| d.checked_mul(10_000)) {
        Some(scaled) => scaled / previous.abs() > NAV_DEVIATION_ALERT_BPS,
        None => true,
    }
}

#[cfg(test)]
mod nav_aggregation_tests {
    use super::*;

    fn quote(source: &'static str, price: i128, weight: u32, updated_at: u64) -> OraclePrice {
        OraclePrice {
            source,
            price,
            weight,
            updated_at,
        }
    }

    #[test]
    fn weighted_average_uses_only_fresh_quotes() {
        let prices = [
            quote("dex", 100_0000000, 1, 1_000),
            quote("pyth", 200_0000000, 1, 1_000),
            quote("band", 900_0000000, 1, 0), // stale
        ];
        let result = aggregate_nav(&prices, 1_030, 60, 2, None);
        assert_eq!(result.status, NavStatus::Fresh);
        assert_eq!(result.nav, Some(150_0000000));
        assert_eq!(result.stale_sources, vec!["band"]);
    }

    #[test]
    fn too_few_fresh_oracles_serves_last_known_as_stale() {
        let prices = [quote("dex", 100, 1, 0), quote("pyth", 200, 1, 1_000)];
        let result = aggregate_nav(&prices, 1_030, 60, 2, Some(42));
        assert_eq!(result.status, NavStatus::Stale);
        assert_eq!(result.nav, Some(42));
        assert_eq!(result.stale_sources, vec!["dex"]);
    }

    #[test]
    fn zero_weight_quotes_are_ignored() {
        let prices = [quote("dex", 100, 0, 1_000), quote("pyth", 300, 2, 1_000)];
        let result = aggregate_nav(&prices, 1_000, 60, 1, None);
        assert_eq!(result.nav, Some(300));
        assert!(result.stale_sources.is_empty());
    }

    #[test]
    fn overflow_is_treated_as_stale() {
        let prices = [quote("dex", i128::MAX, 2, 1_000)];
        let result = aggregate_nav(&prices, 1_000, 60, 1, Some(7));
        assert_eq!(result.status, NavStatus::Stale);
        assert_eq!(result.nav, Some(7));
    }

    #[test]
    fn deviation_alert_triggers_above_five_percent() {
        assert!(!nav_deviation_exceeds_alert(1_000, 1_050));
        assert!(nav_deviation_exceeds_alert(1_000, 1_051));
        assert!(nav_deviation_exceeds_alert(1_000, 940));
        assert!(!nav_deviation_exceeds_alert(1_000, 960));
    }
}

// ── Debt & index token NAV (issue #587) ─────────────────────────────────────

/// Debt-token position with accrued interest and expected-loss reserve (issue #587).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebtTokenPosition {
    pub id: u64,
    pub principal: i128,
    pub debt_index: i128,
    pub accrued_interest: i128,
    pub expected_loss_reserve: i128,
}

/// Mark-to-market of a debt-token accrued interest position, in NAV_SCALE fixed point.
pub fn debt_token_mark_to_market(pos: &DebtTokenPosition) -> i128 {
    pos.accrued_interest
        .saturating_sub(pos.expected_loss_reserve)
        .saturating_mul(10_000_000)
}

/// Index-token streaming fee (basis points per period).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexTokenPosition {
    pub id: u64,
    pub basket_notional: i128,
    pub management_fee_bps: i128,
    pub last_fee_period_start: u64,
}

/// Accrued streaming management fee for index-token, in NAV_SCALE fixed point.
pub fn index_token_accrued_fee(pos: &IndexTokenPosition, now: u64, period_seconds: u64) -> i128 {
    if period_seconds == 0 || now < pos.last_fee_period_start {
        return 0;
    }
    let elapsed = (now - pos.last_fee_period_start) as i128;
    let fee_rate = pos.management_fee_bps as i128 / 10_000i128;
    pos.basket_notional
        .saturating_mul(fee_rate)
        .saturating_mul(elapsed)
        .saturating_div(period_seconds as i128)
}

/// NAV reconciliation drift alert (issue #587).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavReconciliationDrift {
    pub asset_id: u64,
    pub off_chain_nav: i128,
    pub on_chain_nav: i128,
    pub drift_bps: i128,
    pub timestamp: u64,
}

/// Reconciles off-chain computed NAV against on-chain index_price within tolerance (1 stroop).
pub fn check_nav_drift(
    asset_id: u64,
    off_chain_nav: i128,
    on_chain_nav: i128,
    tolerance_stroops: i128,
    timestamp: u64,
) -> Option<NavReconciliationDrift> {
    let drift = (off_chain_nav - on_chain_nav).abs();
    if drift > tolerance_stroops {
        let drift_bps = if on_chain_nav != 0 {
            (drift * 10_000) / on_chain_nav.abs()
        } else if drift > 0 {
            10_000
        } else {
            0
        };
        Some(NavReconciliationDrift {
            asset_id,
            off_chain_nav,
            on_chain_nav,
            drift_bps,
            timestamp,
        })
    } else {
        None
    }
}

// ── FX hedge mark-to-market integration (issue #221) ───────────────────────

/// Read-only view of one on-chain FX hedge position for NAV aggregation.
///
/// Callers populate `current_spot` from the live price feed (the same source
/// that drives `FxHedgePool::update_delta` on-chain). Price fields use the
/// 10_000-scaled FX convention (10_850 = 1.0850); `hedge_size` is in the
/// vault's raw base units, matching the contract's `HedgePositionV2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxHedgePositionView {
    pub id: u64,
    pub base_asset: String,
    pub quote_currency: String,
    pub notional: i128,
    pub hedge_size: i128,
    pub delta_bps: i128,
    pub entry_spot: i128,
    pub current_spot: i128,
}

/// `10^NAV_SCALE` (10_000_000), the fixed-point factor shared with
/// [`aggregate_nav`] and the Stellar 7-decimal amount convention.
const FX_NAV_SCALE_FACTOR: i128 = 10_000_000;

/// Mark-to-market of a single FX hedge, returned in [`NAV_SCALE`] fixed point.
///
/// `mtm = hedge_size * (current_spot - entry_spot) / entry_spot * 10^NAV_SCALE`
///
/// This mirrors `FxHedgePool::close_hedge`'s settlement formula: a long hedge
/// gains when the FX spot rises above its entry. All intermediates use checked
/// i128 arithmetic and saturate to `i128::MIN/MAX` on overflow instead of
/// wrapping. A non-positive entry spot yields zero (no meaningful MTM).
pub fn fx_hedge_mark_to_market(pos: &FxHedgePositionView) -> i128 {
    if pos.entry_spot <= 0 {
        return 0;
    }

    let negative = (pos.hedge_size < 0) ^ (pos.current_spot < pos.entry_spot);
    let saturate = || {
        if negative {
            i128::MIN
        } else {
            i128::MAX
        }
    };

    let spot_delta = match pos.current_spot.checked_sub(pos.entry_spot) {
        Some(d) => d,
        None => return saturate(),
    };
    let product = match pos.hedge_size.checked_mul(spot_delta) {
        Some(p) => p,
        None => return saturate(),
    };
    let scaled = match product.checked_mul(FX_NAV_SCALE_FACTOR) {
        Some(s) => s,
        None => return saturate(),
    };
    scaled.checked_div(pos.entry_spot).unwrap_or_else(saturate)
}

/// Total NAV including FX hedge mark-to-market.
///
/// `base_nav` is the NAV from unhedged assets (already in [`NAV_SCALE`] fixed
/// point); each hedge's MTM is added using live `current_spot` values supplied
/// by the caller. Addition saturates on overflow so one bad position cannot
/// wrap the reported NAV.
pub fn calculate_total_nav(base_nav: i128, hedges: &[FxHedgePositionView]) -> i128 {
    hedges
        .iter()
        .fold(base_nav, |total, hedge| {
            total.saturating_add(fx_hedge_mark_to_market(hedge))
        })
}

/// Composite NAV integrating base assets, FX hedges, debt tokens, and index fees (issue #587).
pub fn calculate_composite_nav(
    base_nav: i128,
    fx_hedges: &[FxHedgePositionView],
    debt_positions: &[DebtTokenPosition],
    index_positions: &[IndexTokenPosition],
    now: u64,
    index_fee_period_seconds: u64,
) -> i128 {
    let mut total = base_nav;

    for hedge in fx_hedges {
        total = total.saturating_add(fx_hedge_mark_to_market(hedge));
    }

    for debt in debt_positions {
        total = total.saturating_add(debt_token_mark_to_market(debt));
    }

    for index in index_positions {
        let fee = index_token_accrued_fee(index, now, index_fee_period_seconds);
        total = total.saturating_sub(fee);
    }

    total
}

#[cfg(test)]
mod debt_token_nav_tests {
    use super::*;

    #[test]
    fn debt_token_mtm_excludes_loss_reserve() {
        let pos = DebtTokenPosition {
            id: 1,
            principal: 1_000_000,
            debt_index: 10_500_000,
            accrued_interest: 50_000,
            expected_loss_reserve: 10_000,
        };
        let mtm = debt_token_mark_to_market(&pos);
        assert_eq!(mtm, (50_000i128 - 10_000) * 10_000_000);
    }

    #[test]
    fn index_token_accrued_fee_scales_with_time() {
        let pos = IndexTokenPosition {
            id: 1,
            basket_notional: 100_000_000i128,
            management_fee_bps: 100, // 1% annually
            last_fee_period_start: 1_000,
        };
        let now = 1_000 + 365 * 24 * 60 * 60; // 1 year later
        let fee = index_token_accrued_fee(&pos, now, 365 * 24 * 60 * 60);
        // 100M * 0.01 = 1M in fixed point
        assert!(fee > 0 && fee < 2_000_000_000_000i128);
    }

    #[test]
    fn nav_drift_detects_divergence() {
        let drift = check_nav_drift(1, 1_000_000, 1_000_002, 1, 0);
        assert!(drift.is_some());
        assert_eq!(drift.unwrap().drift_bps, 20);

        let no_drift = check_nav_drift(1, 1_000_000, 1_000_000, 1, 0);
        assert!(no_drift.is_none());
    }

    #[test]
    fn composite_nav_aggregates_all_components() {
        let base_nav = 1_000_000_000_000i128;
        let fx_hedges = vec![FxHedgePositionView {
            id: 1,
            base_asset: "EUR".into(),
            quote_currency: "USD".into(),
            notional: 1_000_000,
            hedge_size: 1_000_000,
            delta_bps: 9_000,
            entry_spot: 10_000,
            current_spot: 11_000,
        }];
        let debt = vec![DebtTokenPosition {
            id: 1,
            principal: 500_000,
            debt_index: 10_000,
            accrued_interest: 50_000,
            expected_loss_reserve: 5_000,
        }];
        let composite = calculate_composite_nav(&base_nav, &fx_hedges, &debt, &[], 1_000, 1);
        assert!(composite > base_nav);
    }
}

#[cfg(test)]
mod fx_hedge_nav_tests {
    use super::*;

    fn hedge(id: u64, hedge_size: i128, entry_spot: i128, current_spot: i128) -> FxHedgePositionView {
        FxHedgePositionView {
            id,
            base_asset: "EUR".to_string(),
            quote_currency: "USD".to_string(),
            notional: hedge_size * 10_000 / 9_000,
            hedge_size,
            delta_bps: 9_000,
            entry_spot,
            current_spot,
        }
    }

    #[test]
    fn fx_hedge_mtm_is_positive_on_gains_and_negative_on_losses() {
        let gain = hedge(1, 1_000_000, 10_000, 11_000);
        // 1e6 * 1000 / 10000 = 100_000 raw units -> 100_000 * 1e7 = 1e12.
        assert_eq!(fx_hedge_mark_to_market(&gain), 1_000_000_000_000);

        let loss = hedge(2, 1_000_000, 10_000, 9_000);
        assert_eq!(fx_hedge_mark_to_market(&loss), -1_000_000_000_000);

        let flat = hedge(3, 1_000_000, 10_000, 10_000);
        assert_eq!(fx_hedge_mark_to_market(&flat), 0);
    }

    #[test]
    fn zero_or_negative_entry_spot_is_guarded() {
        assert_eq!(fx_hedge_mark_to_market(&hedge(1, 1_000_000, 0, 11_000)), 0);
        assert_eq!(fx_hedge_mark_to_market(&hedge(2, 1_000_000, -100, 11_000)), 0);
    }

    #[test]
    fn total_nav_sums_base_and_all_hedge_mtms_with_saturation() {
        let hedges = [
            hedge(1, 1_000_000, 10_000, 11_000), // +1e12
            hedge(2, 500_000, 10_000, 9_000),    // -5e11
        ];
        let base_nav = 100_000_000_000;
        assert_eq!(calculate_total_nav(base_nav, &hedges), 600_000_000_000);
        assert_eq!(calculate_total_nav(base_nav, &[]), base_nav);

        // Overflow in one MTM saturates instead of wrapping the total.
        let overflowing = FxHedgePositionView {
            hedge_size: i128::MAX,
            ..hedge(3, 1, 1, 1_000_001)
        };
        assert_eq!(calculate_total_nav(base_nav, &[overflowing]), i128::MAX);
    }

    #[test]
    fn thirty_percent_move_mtm_offsets_more_than_sixty_percent_of_base_loss() {
        // Base NAV 100_000.0000000 units; a 30% adverse FX move costs 30_000 units.
        let base_nav = 1_000_000_000_000i128;
        let base_after_move = 700_000_000_000i128;
        let base_loss = base_nav - base_after_move; // 300_000_000_000

        // Delta ~0.9 hedge: 100_000 notional -> 90_000 hedge_size.
        let hedge_position = hedge(1, 90_000, 10_000, 13_000);
        let mtm = fx_hedge_mark_to_market(&hedge_position);
        assert_eq!(mtm, 270_000_000_000);

        assert!(
            mtm * 100 > 60 * base_loss,
            "MTM {mtm} must offset >60% of base loss {base_loss}"
        );
        assert_eq!(calculate_total_nav(base_after_move, &[hedge_position]), 970_000_000_000);
    }
}
