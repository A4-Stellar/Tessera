use proptest::prelude::*;
use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{Address as _, Ledger},
    Address, BytesN, Env, String, Vec,
};
use tessera_asset_token::{AssetTokenContract, AssetTokenContractClient};
use tessera_compliance::{
    ComplianceContract, ComplianceContractClient, ConcentrationLimit, PriceData, Sep40Asset,
};

#[contract]
struct PropSep40Oracle;

#[contracttype]
#[derive(Clone)]
enum OracleKey {
    Price(Sep40Asset),
}

#[contractimpl]
impl PropSep40Oracle {
    pub fn set_price(env: Env, asset: Sep40Asset, price: i128, timestamp: u64) {
        env.storage()
            .instance()
            .set(&OracleKey::Price(asset), &PriceData { price, timestamp });
    }

    pub fn lastprice(env: Env, asset: Sep40Asset) -> Option<PriceData> {
        env.storage().instance().get(&OracleKey::Price(asset))
    }

    pub fn decimals(_env: Env) -> u32 {
        7
    }
}

fn deploy_asset<'a>(
    env: &'a Env,
    admin: &Address,
    compliance_id: &Address,
    symbol: &str,
    supply: i128,
) -> (Address, AssetTokenContractClient<'a>) {
    let id = env.register(AssetTokenContract, ());
    let client = AssetTokenContractClient::new(env, &id);
    client.initialize(
        admin,
        &String::from_str(env, symbol),
        &String::from_str(env, symbol),
        &String::from_str(env, "EQUITY"),
        &supply,
        &0u32,
        compliance_id,
        &String::from_str(env, "Proptest Asset"),
        &1_000_000,
    );
    (id, client)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Verifies that under arbitrary sequences of multi-asset mints, transfers
    /// across linked wallets, and SEP-40 price movements, gated allocations
    /// never exceed the configured BPS or USD concentration caps and stay well
    /// within Soroban CPU/read-entry budgets.
    #[test]
    fn concentration_caps_hold_under_mints_transfers_and_price_moves(
        max_bps in 500u32..=5_000u32,
        max_usd_units in 5_000i128..=50_000i128,
        // Sequence of (token_idx 0|1, wallet_idx 0|1, amount, new_price_cents)
        ops in prop::collection::vec((0usize..2, 0usize..2, 1i128..=300, 10i128..=500), 1..15),
    ) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| {
            l.timestamp = 10_000;
        });

        let admin = Address::generate(&env);
        let w0 = Address::generate(&env);
        let w1 = Address::generate(&env);
        let us = String::from_str(&env, "US");

        let compliance_id = env.register(ComplianceContract, ());
        let compliance = ComplianceContractClient::new(&env, &compliance_id);
        compliance.initialize(&admin);
        compliance.add_to_allowlist(&admin, &admin, &us, &0);
        compliance.add_to_allowlist(&admin, &w0, &us, &0);
        compliance.add_to_allowlist(&admin, &w1, &us, &0);

        let identity_group = BytesN::from_array(&env, &[42u8; 32]);
        compliance.link_identity_account(&admin, &w0, &identity_group);
        compliance.link_identity_account(&admin, &w1, &identity_group);

        let (tok0_id, tok0) = deploy_asset(&env, &admin, &compliance_id, "AST0", 1_000);
        let (tok1_id, tok1) = deploy_asset(&env, &admin, &compliance_id, "AST1", 1_000);

        let oracle_id = env.register(PropSep40Oracle, ());
        let oracle = PropSep40OracleClient::new(&env, &oracle_id);
        let mut prices = [100_000_000i128, 100_000_000i128]; // $10.00 in 7-dec
        oracle.set_price(&Sep40Asset::Stellar(tok0_id.clone()), &prices[0], &10_000);
        oracle.set_price(&Sep40Asset::Stellar(tok1_id.clone()), &prices[1], &10_000);

        let issuer_group = BytesN::from_array(&env, &[7u8; 32]);
        let mut tokens = Vec::new(&env);
        tokens.push_back(tok0_id.clone());
        tokens.push_back(tok1_id.clone());

        let max_usd_7dec = max_usd_units * 10_000_000;
        compliance.set_concentration_limit(
            &admin,
            &ConcentrationLimit {
                issuer_group_id: issuer_group.clone(),
                max_bps,
                max_usd_equivalent: max_usd_7dec,
                registry: None,
                asset_ids: Vec::new(&env),
                token_contracts: tokens,
                price_oracle: Some(oracle_id.clone()),
                max_price_age_secs: 600,
            },
        );

        let mut held = [0i128, 0i128];
        let mut supplies = [1_000i128, 1_000i128];

        for (tok_idx, wallet_idx, amount, price_units) in ops {
            let new_price = price_units * 1_000_000; // $0.10 .. $50.00
            prices[tok_idx] = new_price;
            let tok_id = if tok_idx == 0 { &tok0_id } else { &tok1_id };
            let tok = if tok_idx == 0 { &tok0 } else { &tok1 };
            let wallet = if wallet_idx == 0 { &w0 } else { &w1 };

            oracle.set_price(&Sep40Asset::Stellar(tok_id.clone()), &new_price, &10_000);

            // Reset budget before each compliance check to verify per-call budget stays bounded.
            env.cost_estimate().budget().reset_default();
            let allowed = compliance.check_concentration(
                wallet,
                &issuer_group,
                &Some(tok_id.clone()),
                &amount,
            );

            let projected_bal = held[0] + held[1] + amount;
            let total_float = supplies[0] + supplies[1];
            let projected_usd = (held[0] + if tok_idx == 0 { amount } else { 0 }) * prices[0]
                + (held[1] + if tok_idx == 1 { amount } else { 0 }) * prices[1];

            let expected_bps_ok = projected_bal * 10_000 <= total_float * (max_bps as i128);
            let expected_usd_ok = projected_usd <= max_usd_7dec;
            prop_assert_eq!(allowed, expected_bps_ok && expected_usd_ok);

            if allowed {
                // Mint directly into the linked wallet (or transfer from admin).
                if wallet_idx == 0 {
                    tok.mint(&admin, wallet, &amount);
                    supplies[tok_idx] += amount;
                } else if tok.balance(&admin) >= amount {
                    tok.transfer(&admin, wallet, &amount);
                } else {
                    continue;
                }
                held[tok_idx] += amount;

                // Post-mutation invariants must hold strictly.
                let new_float = supplies[0] + supplies[1];
                let new_held = held[0] + held[1];
                let new_usd = held[0] * prices[0] + held[1] * prices[1];
                prop_assert!(new_held * 10_000 <= new_float * (max_bps as i128));
                prop_assert!(new_usd <= max_usd_7dec);
            }
        }
    }
}
