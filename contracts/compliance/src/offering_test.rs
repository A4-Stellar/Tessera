#![cfg(test)]

use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{Address as _, Ledger},
    Address, Bytes, BytesN, Env, String,
};

use crate::{
    offering::US_JURISDICTION_MASK, ComplianceContract, ComplianceContractClient, OfferingRule,
    OfferingRuleType,
};

/// Minimal mock of `zk_accreditation::ZkAccreditationContract` exposing the
/// exact `check_accreditation_status(identity_commitment: Bytes) -> bool` ABI
/// so `offering.rs` cross-contract ZK accreditation is verified end-to-end.
#[contract]
struct MockZkAccreditationVerifier;

#[contracttype]
#[derive(Clone)]
enum MockZkKey {
    Verified(Bytes),
}

#[contractimpl]
impl MockZkAccreditationVerifier {
    pub fn record_accreditation(env: Env, identity_commitment: Bytes, timestamp: u64) {
        env.storage()
            .persistent()
            .set(&MockZkKey::Verified(identity_commitment), &timestamp);
    }

    pub fn check_accreditation_status(env: Env, identity_commitment: Bytes) -> bool {
        env.storage()
            .persistent()
            .has(&MockZkKey::Verified(identity_commitment))
    }
}

fn setup<'a>() -> (
    Env,
    Address,
    ComplianceContractClient<'a>,
    Address,
    MockZkAccreditationVerifierClient<'a>,
) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.sequence_number = 1_000;
    });
    let compliance_id = env.register(ComplianceContract, ());
    let client = ComplianceContractClient::new(&env, &compliance_id);
    let admin = Address::generate(&env);
    client.initialize(&admin);

    let zk_id = env.register(MockZkAccreditationVerifier, ());
    let zk = MockZkAccreditationVerifierClient::new(&env, &zk_id);
    client.set_zk_accreditation_contract(&admin, &zk_id);

    (env, admin, client, zk_id, zk)
}

fn accredit(
    env: &Env,
    admin: &Address,
    client: &ComplianceContractClient,
    zk: &MockZkAccreditationVerifierClient,
    investor: &Address,
    seed: u8,
) {
    let commitment = Bytes::from_array(env, &[seed; 32]);
    zk.record_accreditation(&commitment, &1_000);
    client.bind_accreditation_commitment(admin, investor, &commitment);
}

#[test]
fn reg_s_blocks_us_during_seasoning_and_allows_after_expiry() {
    let (env, admin, client, _zk_id, _zk) = setup();
    let us_investor = Address::generate(&env);
    let de_investor = Address::generate(&env);
    let sg_investor = Address::generate(&env);

    client.add_to_allowlist(&admin, &us_investor, &String::from_str(&env, "US"), &0);
    client.add_to_allowlist(&admin, &de_investor, &String::from_str(&env, "DE"), &0);
    client.add_to_allowlist(&admin, &sg_investor, &String::from_str(&env, "SG"), &0);

    let tranche = BytesN::from_array(&env, &[1u8; 32]);
    client.set_offering_rule(
        &admin,
        &tranche,
        &OfferingRule {
            rule_type: OfferingRuleType::RegS,
            lockup_end_ledger: 2_000,
            allowed_jurisdictions_bitmap: 0,
            blocked_jurisdictions_bitmap: 0,
        },
    );

    // During seasoning (ledger 1000 < 2000):
    // - Offshore -> Offshore: ALLOWED
    assert!(client.check_offering_transfer(&tranche, &de_investor, &sg_investor));
    // - Admin -> Offshore: ALLOWED
    assert!(client.check_offering_transfer(&tranche, &admin, &de_investor));
    // - Offshore -> US: BLOCKED (US geofencing)
    assert!(!client.check_offering_transfer(&tranche, &de_investor, &us_investor));
    // - Admin -> US: BLOCKED during Reg S seasoning
    assert!(!client.check_offering_transfer(&tranche, &admin, &us_investor));

    // At exact seasoning expiry (ledger 2000): US flow is now ALLOWED
    env.ledger().with_mut(|l| l.sequence_number = 2_000);
    assert!(client.check_offering_transfer(&tranche, &de_investor, &us_investor));
    assert!(client.check_offering_transfer(&tranche, &admin, &us_investor));
}

#[test]
fn reg_d_506c_enforces_lockup_and_bilateral_zk_accreditation_matrix() {
    let (env, admin, client, _zk_id, zk) = setup();
    let acc_a = Address::generate(&env);
    let acc_b = Address::generate(&env);
    let retail = Address::generate(&env);

    let us = String::from_str(&env, "US");
    client.add_to_allowlist(&admin, &acc_a, &us, &0);
    client.add_to_allowlist(&admin, &acc_b, &us, &0);
    client.add_to_allowlist(&admin, &retail, &us, &0);

    accredit(&env, &admin, &client, &zk, &acc_a, 11);
    accredit(&env, &admin, &client, &zk, &acc_b, 22);
    assert!(client.is_investor_accredited(&acc_a));
    assert!(client.is_investor_accredited(&acc_b));
    assert!(!client.is_investor_accredited(&retail));

    let tranche = BytesN::from_array(&env, &[2u8; 32]);
    client.set_offering_rule(
        &admin,
        &tranche,
        &OfferingRule {
            rule_type: OfferingRuleType::RegD506c,
            lockup_end_ledger: 5_000,
            allowed_jurisdictions_bitmap: US_JURISDICTION_MASK,
            blocked_jurisdictions_bitmap: 0,
        },
    );

    // During primary lockup (ledger 1000 < 5000):
    // - Admin -> Accredited: ALLOWED (primary distribution)
    assert!(client.check_offering_transfer(&tranche, &admin, &acc_a));
    // - Admin -> Unaccredited: BLOCKED
    assert!(!client.check_offering_transfer(&tranche, &admin, &retail));
    // - Accredited -> Accredited secondary transfer: BLOCKED during lockup
    assert!(!client.check_offering_transfer(&tranche, &acc_a, &acc_b));

    // After lockup expiry (ledger 5000):
    env.ledger().with_mut(|l| l.sequence_number = 5_000);
    // - Accredited -> Accredited: ALLOWED
    assert!(client.check_offering_transfer(&tranche, &acc_a, &acc_b));
    // - Accredited -> Unaccredited: BLOCKED
    assert!(!client.check_offering_transfer(&tranche, &acc_a, &retail));
    // - Unaccredited -> Accredited: BLOCKED
    assert!(!client.check_offering_transfer(&tranche, &retail, &acc_a));
    // - Unaccredited -> Unaccredited: BLOCKED
    assert!(!client.check_offering_transfer(&tranche, &retail, &retail));
}

#[test]
fn reg_s_and_reg_d_combined_asymmetric_matrix() {
    let (env, admin, client, _zk_id, zk) = setup();
    let us_acc = Address::generate(&env);
    let us_retail = Address::generate(&env);
    let de_retail = Address::generate(&env);
    let sg_retail = Address::generate(&env);

    client.add_to_allowlist(&admin, &us_acc, &String::from_str(&env, "US"), &0);
    client.add_to_allowlist(&admin, &us_retail, &String::from_str(&env, "US"), &0);
    client.add_to_allowlist(&admin, &de_retail, &String::from_str(&env, "DE"), &0);
    client.add_to_allowlist(&admin, &sg_retail, &String::from_str(&env, "SG"), &0);
    accredit(&env, &admin, &client, &zk, &us_acc, 33);

    let tranche = BytesN::from_array(&env, &[3u8; 32]);
    client.set_offering_rule(
        &admin,
        &tranche,
        &OfferingRule {
            rule_type: OfferingRuleType::RegSAndRegD,
            lockup_end_ledger: 3_000,
            allowed_jurisdictions_bitmap: 0,
            blocked_jurisdictions_bitmap: 0,
        },
    );

    // During seasoning: offshore-to-offshore allowed, US blocked even if accredited
    assert!(client.check_offering_transfer(&tranche, &de_retail, &sg_retail));
    assert!(!client.check_offering_transfer(&tranche, &de_retail, &us_acc));
    assert!(!client.check_offering_transfer(&tranche, &de_retail, &us_retail));

    // After seasoning: US accredited allowed, US unaccredited still blocked
    env.ledger().with_mut(|l| l.sequence_number = 3_000);
    assert!(client.check_offering_transfer(&tranche, &de_retail, &us_acc));
    assert!(!client.check_offering_transfer(&tranche, &de_retail, &us_retail));
    assert!(!client.check_offering_transfer(&tranche, &us_retail, &de_retail));
    assert!(client.check_offering_transfer(&tranche, &us_acc, &de_retail));
}

#[test]
fn jurisdiction_bitmaps_and_custom_bit_mapping() {
    let (env, admin, client, _zk_id, _zk) = setup();
    let de = Address::generate(&env);
    let sg = Address::generate(&env);
    let custom = Address::generate(&env);

    client.add_to_allowlist(&admin, &de, &String::from_str(&env, "DE"), &0);
    client.add_to_allowlist(&admin, &sg, &String::from_str(&env, "SG"), &0);
    client.add_to_allowlist(&admin, &custom, &String::from_str(&env, "LI"), &0);

    // Map Liechtenstein ("LI") to bit 20.
    client.set_jurisdiction_bit(&admin, &String::from_str(&env, "LI"), &20);

    let tranche = BytesN::from_array(&env, &[4u8; 32]);
    // Allow DE (bit 2) and LI (bit 20); block SG (bit 5).
    client.set_offering_rule(
        &admin,
        &tranche,
        &OfferingRule {
            rule_type: OfferingRuleType::Unrestricted,
            lockup_end_ledger: 0,
            allowed_jurisdictions_bitmap: (1u64 << 2) | (1u64 << 20),
            blocked_jurisdictions_bitmap: 1u64 << 5,
        },
    );

    assert!(client.check_offering_transfer(&tranche, &de, &custom));
    assert!(client.check_offering_transfer(&tranche, &custom, &de));
    assert!(!client.check_offering_transfer(&tranche, &de, &sg));
    assert!(!client.check_offering_transfer(&tranche, &sg, &de));
}
