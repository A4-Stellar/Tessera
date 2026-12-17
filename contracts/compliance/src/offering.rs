//! Reg S / Reg D jurisdiction lockup and dynamic US-person geofencing (issue #538).
//!
//! Models per-tranche `OfferingRule` policies with primary-distribution lockup
//! / seasoning schedules, 64-bit jurisdiction allow/block bitmaps, asymmetric
//! transfer matrix enforcement, and privacy-preserving ZK accreditation checks
//! integrated with `zk_accreditation.rs` and `zk_aggregator.rs`.

use soroban_sdk::{
    contracttype, panic_with_error, Address, Bytes, BytesN, Env, IntoVal, String, Symbol, Val, Vec,
};

use crate::{zk_aggregator, ComplianceStatus, DataKey, Error, KycRecord};

/// Canonical bit index for United States (`"US"`) in jurisdiction bitmaps.
pub const US_JURISDICTION_BIT: u32 = 0;
pub const US_JURISDICTION_MASK: u64 = 1u64 << US_JURISDICTION_BIT;

const MIN_PERSISTENT_TTL: u32 = 100_000;
const TARGET_PERSISTENT_TTL: u32 = 120_000;

/// Securities offering exemption regime governing a token tranche.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfferingRuleType {
    /// No offering-specific matrix beyond base KYC, lockup, and bitmaps.
    Unrestricted,
    /// U.S. SEC Regulation D Rule 506(c): accredited investors only; primary
    /// distribution lockup blocks secondary transfers until `lockup_end_ledger`,
    /// and all transfers require sender & receiver accreditation attestations.
    RegD506c,
    /// U.S. SEC Regulation S offshore distribution: US-resident credentials are
    /// geofenced out until `lockup_end_ledger` seasoning expiry; offshore-to-
    /// offshore transfers remain permitted during seasoning.
    RegS,
    /// Combined Reg S + Reg D regime: US persons are geofenced during seasoning
    /// and must hold valid accreditation attestations after seasoning expiry.
    RegSAndRegD,
}

/// Per-tranche regulatory offering rule with lockup/seasoning schedule and
/// 64-bit jurisdiction bitmaps.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfferingRule {
    pub rule_type: OfferingRuleType,
    /// Ledger sequence at which primary lockup / Reg S seasoning expires.
    /// `0` means no active lockup/seasoning window.
    pub lockup_end_ledger: u32,
    /// Bitmask of permitted jurisdictions. `0` means all non-blocked
    /// jurisdictions are permitted (subject to `rule_type` geofencing).
    pub allowed_jurisdictions_bitmap: u64,
    /// Bitmask of explicitly blocked jurisdictions (takes precedence over
    /// `allowed_jurisdictions_bitmap`).
    pub blocked_jurisdictions_bitmap: u64,
}

#[contracttype]
#[derive(Clone)]
pub(crate) enum OfferingDataKey {
    Rule(BytesN<32>),
    JurisdictionBit(String),
    ZkAccreditationContract,
    AccreditationCommitment(Address),
}

pub(crate) fn set_rule(env: &Env, tranche_id: &BytesN<32>, rule: OfferingRule) {
    // Reject contradictory rules where a jurisdiction is both required and blocked
    // when allowed bitmap is non-zero and completely masked out.
    if rule.allowed_jurisdictions_bitmap != 0
        && (rule.allowed_jurisdictions_bitmap & !rule.blocked_jurisdictions_bitmap) == 0
    {
        panic_with_error!(env, Error::OfferingRuleInvalid);
    }
    env.storage()
        .instance()
        .set(&OfferingDataKey::Rule(tranche_id.clone()), &rule);
}

pub(crate) fn remove_rule(env: &Env, tranche_id: &BytesN<32>) {
    env.storage()
        .instance()
        .remove(&OfferingDataKey::Rule(tranche_id.clone()));
}

pub(crate) fn get_rule(env: &Env, tranche_id: &BytesN<32>) -> Option<OfferingRule> {
    env.storage()
        .instance()
        .get(&OfferingDataKey::Rule(tranche_id.clone()))
}

pub(crate) fn set_jurisdiction_bit(env: &Env, jurisdiction: String, bit: u32) {
    if bit >= 64 {
        panic_with_error!(env, Error::OfferingRuleInvalid);
    }
    env.storage()
        .instance()
        .set(&OfferingDataKey::JurisdictionBit(jurisdiction), &bit);
}

pub(crate) fn set_zk_accreditation_contract(env: &Env, verifier: Address) {
    env.storage()
        .instance()
        .set(&OfferingDataKey::ZkAccreditationContract, &verifier);
}

pub(crate) fn get_zk_accreditation_contract(env: &Env) -> Option<Address> {
    env.storage()
        .instance()
        .get(&OfferingDataKey::ZkAccreditationContract)
}

/// Bind `investor` to their privacy-preserving ZK accreditation identity
/// commitment (verified on `zk_accreditation.rs` without exposing raw net-worth
/// metadata).
pub(crate) fn bind_accreditation_commitment(
    env: &Env,
    investor: &Address,
    identity_commitment: Bytes,
) {
    if identity_commitment.is_empty() {
        panic_with_error!(env, Error::OfferingRuleInvalid);
    }
    let key = OfferingDataKey::AccreditationCommitment(investor.clone());
    env.storage().persistent().set(&key, &identity_commitment);
    env.storage()
        .persistent()
        .extend_ttl(&key, MIN_PERSISTENT_TTL, TARGET_PERSISTENT_TTL);
}

pub(crate) fn get_accreditation_commitment(env: &Env, investor: &Address) -> Option<Bytes> {
    env.storage()
        .persistent()
        .get(&OfferingDataKey::AccreditationCommitment(investor.clone()))
}

/// Resolve the 0..63 bitmap bit index for an ISO jurisdiction code.
/// Checks admin-configured overrides first, then falls back to canonical codes.
pub(crate) fn jurisdiction_bit(env: &Env, jurisdiction: &String) -> Option<u32> {
    if let Some(bit) = env
        .storage()
        .instance()
        .get::<_, u32>(&OfferingDataKey::JurisdictionBit(jurisdiction.clone()))
    {
        return Some(bit);
    }
    if *jurisdiction == String::from_str(env, "US") {
        Some(0)
    } else if *jurisdiction == String::from_str(env, "GB")
        || *jurisdiction == String::from_str(env, "UK")
    {
        Some(1)
    } else if *jurisdiction == String::from_str(env, "DE") {
        Some(2)
    } else if *jurisdiction == String::from_str(env, "FR") {
        Some(3)
    } else if *jurisdiction == String::from_str(env, "CH") {
        Some(4)
    } else if *jurisdiction == String::from_str(env, "SG") {
        Some(5)
    } else if *jurisdiction == String::from_str(env, "JP") {
        Some(6)
    } else if *jurisdiction == String::from_str(env, "CA") {
        Some(7)
    } else if *jurisdiction == String::from_str(env, "AU") {
        Some(8)
    } else if *jurisdiction == String::from_str(env, "AE") {
        Some(9)
    } else if *jurisdiction == String::from_str(env, "HK") {
        Some(10)
    } else if *jurisdiction == String::from_str(env, "KE") {
        Some(11)
    } else if *jurisdiction == String::from_str(env, "NG") {
        Some(12)
    } else if *jurisdiction == String::from_str(env, "ZA") {
        Some(13)
    } else if *jurisdiction == String::from_str(env, "BR") {
        Some(14)
    } else if *jurisdiction == String::from_str(env, "MX") {
        Some(15)
    } else {
        None
    }
}

pub(crate) fn is_us_jurisdiction(env: &Env, jurisdiction: &String) -> bool {
    jurisdiction_bit(env, jurisdiction) == Some(US_JURISDICTION_BIT)
}

/// Returns `true` if `investor` holds a valid, privacy-preserving accreditation
/// attestation via either:
/// 1. An unexpired aggregated ZK accreditation (`zk_aggregator.rs`), or
/// 2. A verified identity commitment on the configured `ZkAccreditationContract`
///    (`zk_accreditation.rs`), proving net worth >= $1M without exposing raw
///    financial metadata.
pub(crate) fn is_accredited(env: &Env, investor: &Address) -> bool {
    let now = env.ledger().sequence();
    if let Some(acc) = zk_aggregator::accreditation(env, investor) {
        if now < acc.valid_until {
            return true;
        }
    }
    if let (Some(verifier), Some(commitment)) = (
        get_zk_accreditation_contract(env),
        get_accreditation_commitment(env, investor),
    ) {
        let args: Vec<Val> = (commitment,).into_val(env);
        let verified: bool = env.invoke_contract(
            &verifier,
            &Symbol::new(env, "check_accreditation_status"),
            args,
        );
        if verified {
            return true;
        }
    }
    false
}

/// Enforce the asymmetric Reg S / Reg D transfer matrix for `tranche_id` on a
/// prospective transfer `from -> to`.
pub(crate) fn check_transfer(
    env: &Env,
    tranche_id: &BytesN<32>,
    from: &Address,
    to: &Address,
) -> bool {
    let Some(rule) = get_rule(env, tranche_id) else {
        return true;
    };

    let now = env.ledger().sequence();
    let in_lockup = rule.lockup_end_ledger != 0 && now < rule.lockup_end_ledger;

    let from_is_admin = env
        .storage()
        .instance()
        .get::<_, Address>(&DataKey::Admin)
        .is_some_and(|a| a == *from);

    // Receiver must always have an active, approved KYC record.
    let Some(to_record) = active_kyc_record(env, to, now) else {
        return false;
    };
    if !jurisdiction_allowed_by_bitmap(env, &to_record.jurisdiction, &rule) {
        return false;
    }

    // Non-admin sender must also have an active, approved KYC record and pass
    // jurisdiction bitmaps.
    let from_record = if from_is_admin {
        None
    } else {
        let Some(rec) = active_kyc_record(env, from, now) else {
            return false;
        };
        if !jurisdiction_allowed_by_bitmap(env, &rec.jurisdiction, &rule) {
            return false;
        }
        Some(rec)
    };

    let to_is_us = is_us_jurisdiction(env, &to_record.jurisdiction);
    let from_is_us = from_record
        .as_ref()
        .is_some_and(|r| is_us_jurisdiction(env, &r.jurisdiction));

    match rule.rule_type {
        OfferingRuleType::Unrestricted => {
            if in_lockup && !from_is_admin {
                return false;
            }
            true
        }
        OfferingRuleType::RegS => {
            // Dynamic US-person geofencing: Reg S tokens cannot flow to US
            // residents (neither primary nor secondary) until seasoning expires.
            if in_lockup && to_is_us {
                return false;
            }
            true
        }
        OfferingRuleType::RegD506c => {
            // Receiver must always be accredited.
            if !is_accredited(env, to) {
                return false;
            }
            if from_is_admin {
                // Primary distribution from issuer/admin is allowed during lockup.
                return true;
            }
            // Secondary transfers are locked during primary distribution lockup
            // and require both sender and receiver accreditation thereafter.
            if in_lockup {
                return false;
            }
            is_accredited(env, from)
        }
        OfferingRuleType::RegSAndRegD => {
            // US-person geofencing during Reg S seasoning period.
            if in_lockup && to_is_us {
                return false;
            }
            // Any US-person involvement requires accreditation attestation.
            if to_is_us && !is_accredited(env, to) {
                return false;
            }
            if from_is_us && !from_is_admin && !is_accredited(env, from) {
                return false;
            }
            true
        }
    }
}

fn active_kyc_record(env: &Env, addr: &Address, now: u32) -> Option<KycRecord> {
    let rec: KycRecord = env.storage().persistent().get(&DataKey::Record(addr.clone()))?;
    if rec.status != ComplianceStatus::Approved {
        return None;
    }
    if rec.expires_at != 0 && now >= rec.expires_at {
        return None;
    }
    if crate::ComplianceContract::is_jurisdiction_blocked(env.clone(), rec.jurisdiction.clone()) {
        return None;
    }
    Some(rec)
}

fn jurisdiction_allowed_by_bitmap(
    env: &Env,
    jurisdiction: &String,
    rule: &OfferingRule,
) -> bool {
    let mask = match jurisdiction_bit(env, jurisdiction) {
        Some(bit) if bit < 64 => 1u64 << bit,
        _ => {
            // Unknown jurisdiction: allowed only if no explicit allowlist bitmap
            // is enforced.
            return rule.allowed_jurisdictions_bitmap == 0;
        }
    };
    if (rule.blocked_jurisdictions_bitmap & mask) != 0 {
        return false;
    }
    if rule.allowed_jurisdictions_bitmap != 0 && (rule.allowed_jurisdictions_bitmap & mask) == 0 {
        return false;
    }
    true
}
