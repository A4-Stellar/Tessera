#![cfg(test)]

use soroban_sdk::{
    testutils::{Address as _, Events as _, Ledger},
    Address, Env,
};

use crate::{
    ComplianceContract, ComplianceContractClient, ExemptContractKind, WashTradeConfig,
};

fn setup<'a>() -> (Env, Address, ComplianceContractClient<'a>) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.sequence_number = 1_000;
    });
    let contract_id = env.register(ComplianceContract, ());
    let client = ComplianceContractClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.initialize(&admin);
    client.set_wash_trade_config(
        &admin,
        &WashTradeConfig {
            cooldown_ledgers: 50,
            ring_capacity: 8,
            block_on_detect: true,
        },
    );
    (env, admin, client)
}

#[test]
fn blocks_direct_self_transfer_and_emits_event() {
    let (env, _admin, client) = setup();
    let alice = Address::generate(&env);

    assert!(!client.check_and_record_transfer(&alice, &alice, &500));
    assert!(!env.events().all().events().is_empty());
}

#[test]
fn detects_and_blocks_2_hop_reciprocal_within_cooldown() {
    let (env, _admin, client) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);

    // Leg 1: A -> B at ledger 1000
    assert!(client.check_and_record_transfer(&alice, &bob, &1_000));

    // Leg 2: B -> A within cooldown (ledger 1020) -> blocked + event emitted
    env.ledger().with_mut(|l| l.sequence_number = 1_020);
    assert!(!client.check_and_record_transfer(&bob, &alice, &1_000));
    assert!(!env.events().all().events().is_empty());

    // After cooldown expires (ledger 1051 > 1000 + 50) -> allowed
    env.ledger().with_mut(|l| l.sequence_number = 1_051);
    assert!(client.check_and_record_transfer(&bob, &alice, &1_000));
}

#[test]
fn detects_and_blocks_3_hop_cycle_within_cooldown() {
    let (env, _admin, client) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let carol = Address::generate(&env);

    // A -> B at 1000
    assert!(client.check_and_record_transfer(&alice, &bob, &750));
    // B -> C at 1010
    env.ledger().with_mut(|l| l.sequence_number = 1_010);
    assert!(client.check_and_record_transfer(&bob, &carol, &750));
    // C -> A at 1025 -> 3-hop cycle A -> B -> C -> A blocked + event emitted
    env.ledger().with_mut(|l| l.sequence_number = 1_025);
    assert!(!client.check_and_record_transfer(&carol, &alice, &750));
    assert!(!env.events().all().events().is_empty());

    // After cooldown expires (ledger 1051), C -> A is permitted
    env.ledger().with_mut(|l| l.sequence_number = 1_051);
    assert!(client.check_and_record_transfer(&carol, &alice, &750));
}

#[test]
fn exempts_amm_orderbook_and_settlement_with_zero_false_positives() {
    let (env, admin, client) = setup();
    let alice = Address::generate(&env);
    let amm = Address::generate(&env);
    let orderbook = Address::generate(&env);
    let settlement = Address::generate(&env);

    client.set_exempt_contract(&admin, &amm, &ExemptContractKind::Amm);
    client.set_exempt_contract(&admin, &orderbook, &ExemptContractKind::Orderbook);
    client.set_exempt_contract(&admin, &settlement, &ExemptContractKind::Settlement);

    assert_eq!(
        client.get_exempt_contract_kind(&amm),
        Some(ExemptContractKind::Amm)
    );

    // Rapid round-trips through AMM, orderbook, and settlement must always pass
    // without emitting suspicious-flow events.
    for venue in [&amm, &orderbook, &settlement] {
        assert!(client.check_and_record_transfer(&alice, venue, &2_000));
        assert!(client.check_and_record_transfer(venue, &alice, &2_000));
    }

    // Removing exemption re-enables 2-hop detection.
    client.remove_exempt_contract(&admin, &amm);
    assert_eq!(client.get_exempt_contract_kind(&amm), None);
    assert!(client.check_and_record_transfer(&alice, &amm, &2_000));
    assert!(!client.check_and_record_transfer(&amm, &alice, &2_000));
}

#[test]
fn flag_only_mode_emits_event_without_blocking() {
    let (env, admin, client) = setup();
    client.set_wash_trade_config(
        &admin,
        &WashTradeConfig {
            cooldown_ledgers: 50,
            ring_capacity: 8,
            block_on_detect: false,
        },
    );
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);

    assert!(client.check_and_record_transfer(&alice, &bob, &100));
    // Reciprocal transfer is flagged (event emitted) but allowed.
    assert!(client.check_and_record_transfer(&bob, &alice, &100));
    assert!(!env.events().all().events().is_empty());
}

#[test]
fn ring_buffer_evicts_oldest_entries_when_full() {
    let (env, admin, client) = setup();
    client.set_wash_trade_config(
        &admin,
        &WashTradeConfig {
            cooldown_ledgers: 100,
            ring_capacity: 3,
            block_on_detect: true,
        },
    );
    let alice = Address::generate(&env);
    let b0 = Address::generate(&env);
    let b1 = Address::generate(&env);
    let b2 = Address::generate(&env);
    let b3 = Address::generate(&env);

    assert!(client.check_and_record_transfer(&alice, &b0, &10));
    assert!(client.check_and_record_transfer(&alice, &b1, &10));
    assert!(client.check_and_record_transfer(&alice, &b2, &10));
    assert_eq!(client.get_transfer_ring(&alice).len(), 3);

    // 4th transfer overwrites slot 0 (b0).
    assert!(client.check_and_record_transfer(&alice, &b3, &10));
    assert_eq!(client.get_transfer_ring(&alice).len(), 3);

    // b0 was evicted, so b0 -> alice is no longer in alice's ring; b3 still is.
    assert!(client.check_and_record_transfer(&b0, &alice, &10));
    assert!(!client.check_and_record_transfer(&b3, &alice, &10));
}

#[test]
fn disabled_when_cooldown_is_zero() {
    let (env, admin, client) = setup();
    client.set_wash_trade_config(
        &admin,
        &WashTradeConfig {
            cooldown_ledgers: 0,
            ring_capacity: 8,
            block_on_detect: true,
        },
    );
    let alice = Address::generate(&env);
    assert!(client.check_and_record_transfer(&alice, &alice, &100));
}
