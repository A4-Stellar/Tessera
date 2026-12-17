#![cfg(test)]

extern crate std;

use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{Address as _, Ledger},
    Address, BytesN, Env, String, Vec,
};
use tessera_asset_token::{AssetTokenContract, AssetTokenContractClient};
use tessera_registry::{RegistryContract, RegistryContractClient};

use crate::{
    ComplianceContract, ComplianceContractClient, ConcentrationLimit, PriceData, Sep40Asset,
};

/// Minimal SEP-40 price oracle test double.
#[contract]
pub struct MockSep40Oracle;

#[contracttype]
#[derive(Clone)]
enum OracleKey {
    Decimals,
    Price(Sep40Asset),
}

#[contractimpl]
impl MockSep40Oracle {
    pub fn set_decimals(env: Env, decimals: u32) {
        env.storage().instance().set(&OracleKey::Decimals, &decimals);
    }

    pub fn set_price(env: Env, asset: Sep40Asset, price: i128, timestamp: u64) {
        env.storage()
            .instance()
            .set(&OracleKey::Price(asset), &PriceData { price, timestamp });
    }

    pub fn lastprice(env: Env, asset: Sep40Asset) -> Option<PriceData> {
        env.storage().instance().get(&OracleKey::Price(asset))
    }

    pub fn decimals(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&OracleKey::Decimals)
            .unwrap_or(7)
    }
}

fn deploy_token<'a>(
    env: &'a Env,
    admin: &Address,
    compliance_id: &Address,
    name: &str,
    symbol: &str,
    supply: i128,
) -> (Address, AssetTokenContractClient<'a>) {
    let token_id = env.register(AssetTokenContract, ());
    let client = AssetTokenContractClient::new(env, &token_id);
    client.initialize(
        admin,
        &String::from_str(env, name),
        &String::from_str(env, symbol),
        &String::from_str(env, "REAL_ESTATE"),
        &supply,
        &0u32,
        compliance_id,
        &String::from_str(env, "Tokenized RWA"),
        &1_000_000i128,
    );
    (token_id, client)
}

#[test]
fn cross_asset_bps_cap_aggregates_across_registry_assets_and_enforces_in_is_allowed() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let issuer = Address::generate(&env);
    let investor = Address::generate(&env);
    let us = String::from_str(&env, "US");

    let compliance_id = env.register(ComplianceContract, ());
    let compliance = ComplianceContractClient::new(&env, &compliance_id);
    compliance.initialize(&admin);
    compliance.add_to_allowlist(&admin, &admin, &us, &0);
    compliance.add_to_allowlist(&admin, &investor, &us, &0);

    // Two assets from the same issuer, each with 1_000 supply => 2_000 total float.
    let (tok_a_id, tok_a) = deploy_token(&env, &admin, &compliance_id, "Tower A", "TWRA", 1_000);
    let (tok_b_id, tok_b) = deploy_token(&env, &admin, &compliance_id, "Tower B", "TWRB", 1_000);

    let registry_id = env.register(RegistryContract, ());
    let registry = RegistryContractClient::new(&env, &registry_id);
    registry.initialize(&admin);
    let id_a = registry.register_asset(
        &issuer,
        &tok_a_id,
        &String::from_str(&env, "Tower A"),
        &String::from_str(&env, "REAL_ESTATE"),
        &1_000_000,
    );
    let id_b = registry.register_asset(
        &issuer,
        &tok_b_id,
        &String::from_str(&env, "Tower B"),
        &String::from_str(&env, "REAL_ESTATE"),
        &1_000_000,
    );

    // Transfer 150 of Tower A and 100 of Tower B to investor (250 / 2000 = 12.5% = 1250 bps).
    tok_a.transfer(&admin, &investor, &150);
    tok_b.transfer(&admin, &investor, &100);

    let group_id = BytesN::from_array(&env, &[1u8; 32]);
    let mut asset_ids = Vec::new(&env);
    asset_ids.push_back(id_a);
    asset_ids.push_back(id_b);

    // Cap at 15% (1500 bps) of combined issuer float.
    compliance.set_concentration_limit(
        &admin,
        &ConcentrationLimit {
            issuer_group_id: group_id.clone(),
            max_bps: 1_500,
            max_usd_equivalent: 0,
            registry: Some(registry_id.clone()),
            asset_ids: asset_ids.clone(),
            token_contracts: Vec::new(&env),
            price_oracle: None,
            max_price_age_secs: 0,
        },
    );

    // Current holdings: 250 / 2000 = 1250 bps <= 1500 bps -> allowed.
    assert!(compliance.is_allowed(&investor));
    // Adding 50 more -> 300 / 2000 = 1500 bps -> still allowed.
    assert!(compliance.check_concentration(&investor, &group_id, &Some(tok_a_id.clone()), &50));
    // Adding 51 more -> 301 / 2000 = 1505 bps -> rejected.
    assert!(!compliance.check_concentration(&investor, &group_id, &Some(tok_a_id.clone()), &51));

    let snap = compliance
        .get_exposure_snapshot(&investor, &group_id)
        .expect("exposure snapshot should be cached");
    assert_eq!(snap.total_balance, 301);
    assert_eq!(snap.total_float, 2_000);
    assert_eq!(snap.effective_bps, 1_505);

    // Tighten cap to 10% (1000 bps): investor's existing 12.5% now fails `is_allowed`.
    compliance.set_concentration_limit(
        &admin,
        &ConcentrationLimit {
            issuer_group_id: group_id.clone(),
            max_bps: 1_000,
            max_usd_equivalent: 0,
            registry: Some(registry_id),
            asset_ids,
            token_contracts: Vec::new(&env),
            price_oracle: None,
            max_price_age_secs: 0,
        },
    );
    assert!(!compliance.is_allowed(&investor));

    // Removing the limit restores `is_allowed`.
    compliance.remove_concentration_limit(&admin, &group_id);
    assert!(compliance.is_allowed(&investor));
}

#[test]
fn sep40_usd_cap_enforces_price_movements_and_fails_closed_on_stale_feed() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.timestamp = 1_000;
    });

    let admin = Address::generate(&env);
    let investor = Address::generate(&env);
    let us = String::from_str(&env, "US");

    let compliance_id = env.register(ComplianceContract, ());
    let compliance = ComplianceContractClient::new(&env, &compliance_id);
    compliance.initialize(&admin);
    compliance.add_to_allowlist(&admin, &admin, &us, &0);
    compliance.add_to_allowlist(&admin, &investor, &us, &0);

    let (tok_a_id, tok_a) = deploy_token(&env, &admin, &compliance_id, "Bond A", "BNDA", 10_000);
    let (tok_b_id, tok_b) = deploy_token(&env, &admin, &compliance_id, "Bond B", "BNDB", 10_000);

    tok_a.transfer(&admin, &investor, &100);
    tok_b.transfer(&admin, &investor, &50);

    let oracle_id = env.register(MockSep40Oracle, ());
    let oracle = MockSep40OracleClient::new(&env, &oracle_id);
    oracle.set_decimals(&7u32);
    // Bond A = $10.00, Bond B = $20.00 -> investor holds $1,000 + $1,000 = $2,000.
    oracle.set_price(&Sep40Asset::Stellar(tok_a_id.clone()), &100_000_000, &1_000);
    oracle.set_price(&Sep40Asset::Stellar(tok_b_id.clone()), &200_000_000, &1_000);

    let group_id = BytesN::from_array(&env, &[2u8; 32]);
    let mut tokens = Vec::new(&env);
    tokens.push_back(tok_a_id.clone());
    tokens.push_back(tok_b_id.clone());

    // Cap at $2,500 (7 decimals = 25_000_000_000), max price age 300s.
    compliance.set_concentration_limit(
        &admin,
        &ConcentrationLimit {
            issuer_group_id: group_id.clone(),
            max_bps: 0,
            max_usd_equivalent: 25_000_000_000,
            registry: None,
            asset_ids: Vec::new(&env),
            token_contracts: tokens,
            price_oracle: Some(oracle_id.clone()),
            max_price_age_secs: 300,
        },
    );

    // $2,000 <= $2,500 -> allowed.
    assert!(compliance.is_allowed(&investor));
    // Adding 50 Bond A ($500) -> $2,500 -> allowed.
    assert!(compliance.check_concentration(&investor, &group_id, &Some(tok_a_id.clone()), &50));
    // Adding 51 Bond A ($510) -> $2,510 -> rejected.
    assert!(!compliance.check_concentration(&investor, &group_id, &Some(tok_a_id.clone()), &51));

    // Price of Bond A jumps to $16.00 -> holdings now $1,600 + $1,000 = $2,600 > $2,500 -> blocked!
    oracle.set_price(&Sep40Asset::Stellar(tok_a_id.clone()), &160_000_000, &1_000);
    assert!(!compliance.is_allowed(&investor));

    // Price returns to $10.00, then ledger advances past 300s staleness window -> fail closed!
    oracle.set_price(&Sep40Asset::Stellar(tok_a_id), &100_000_000, &1_000);
    assert!(compliance.is_allowed(&investor));
    env.ledger().with_mut(|l| {
        l.timestamp = 1_301;
    });
    assert!(!compliance.is_allowed(&investor));
}

#[test]
fn linked_identity_group_prevents_split_account_sybil_bypass() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let wallet_a = Address::generate(&env);
    let wallet_b = Address::generate(&env);
    let us = String::from_str(&env, "US");

    let compliance_id = env.register(ComplianceContract, ());
    let compliance = ComplianceContractClient::new(&env, &compliance_id);
    compliance.initialize(&admin);
    compliance.add_to_allowlist(&admin, &admin, &us, &0);
    compliance.add_to_allowlist(&admin, &wallet_a, &us, &0);
    compliance.add_to_allowlist(&admin, &wallet_b, &us, &0);

    let (tok_id, tok) = deploy_token(&env, &admin, &compliance_id, "Fund I", "FNDI", 1_000);

    // Split 120 tokens across two wallets: 60 + 60 = 12% (1200 bps).
    tok.transfer(&admin, &wallet_a, &60);
    tok.transfer(&admin, &wallet_b, &60);

    let issuer_group = BytesN::from_array(&env, &[3u8; 32]);
    let mut tokens = Vec::new(&env);
    tokens.push_back(tok_id.clone());

    // Cap at 10% (1000 bps).
    compliance.set_concentration_limit(
        &admin,
        &ConcentrationLimit {
            issuer_group_id: issuer_group.clone(),
            max_bps: 1_000,
            max_usd_equivalent: 0,
            registry: None,
            asset_ids: Vec::new(&env),
            token_contracts: tokens,
            price_oracle: None,
            max_price_age_secs: 0,
        },
    );

    // Before linking, each wallet appears to hold 6% <= 10%.
    assert!(compliance.is_allowed(&wallet_a));
    assert!(compliance.is_allowed(&wallet_b));

    // Link both wallets to the same investor identity group.
    let identity_group = BytesN::from_array(&env, &[9u8; 32]);
    compliance.link_identity_account(&admin, &wallet_a, &identity_group);
    compliance.link_identity_account(&admin, &wallet_b, &identity_group);

    assert_eq!(compliance.get_identity_group(&wallet_a), identity_group);
    assert_eq!(compliance.get_identity_group(&wallet_b), identity_group);

    // Combined exposure is 120 / 1000 = 1200 bps > 1000 bps -> BOTH wallets blocked!
    assert!(!compliance.is_allowed(&wallet_a));
    assert!(!compliance.is_allowed(&wallet_b));

    let snap = compliance
        .get_exposure_snapshot(&wallet_a, &issuer_group)
        .unwrap();
    assert_eq!(snap.total_balance, 120);
    assert_eq!(snap.effective_bps, 1_200);
}
