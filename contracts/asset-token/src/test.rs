use super::*;
use crate::permit::PermitPayload;
use ed25519_dalek::{Signature, Signer, SigningKey};
use multi_class::{ClassPolicy, ShareClass};
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger},
    token,
    xdr::{AccountId, PublicKey, ScAddress, ScVal, ToXdr, Uint256},
    BytesN, TryFromVal,
};

#[contract]
struct Gate;

#[contractimpl]
impl Gate {
    pub fn is_allowed(env: Env, who: Address) -> bool {
        !env.storage()
            .persistent()
            .get::<_, bool>(&who)
            .unwrap_or(false)
    }
    pub fn check_velocity(_env: Env, _who: Address, _amount: i128, _jurisdiction: String) -> bool {
        true
    }
    pub fn block(env: Env, who: Address) {
        env.storage().persistent().set(&who, &true);
    }
}

struct Fixture {
    env: Env,
    token: AssetTokenContractClient<'static>,
    admin: Address,
    alice: Address,
    bob: Address,
    gate: Address,
}

impl Fixture {
    fn new(supply: i128) -> Self {
        let env = Env::default();
        env.mock_all_auths();
        let gate = env.register(Gate, ());
        let token = AssetTokenContractClient::new(&env, &env.register(AssetTokenContract, ()));
        let admin = Address::generate(&env);
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let s = String::from_str(&env, "Equity");
        token.initialize(&admin, &s, &s, &s, &supply, &7, &gate, &s, &0);
        Self {
            env,
            token,
            admin,
            alice,
            bob,
            gate,
        }
    }

    fn classes() -> Self {
        let f = Self::new(0);
        f.token.enable_multi_class(&f.admin);
        f.token
            .mint_class(&f.admin, &ShareClass::ClassA, &f.alice, &100);
        f.token
            .mint_class(&f.admin, &ShareClass::ClassB, &f.bob, &60);
        f
    }

    fn conserved(&self) {
        assert_eq!(
            self.token.total_supply(),
            [&self.admin, &self.alice, &self.bob, &self.token.address]
                .iter()
                .map(|a| self.token.balance(a))
                .sum::<i128>()
        );
    }

    fn classes_conserved(&self) {
        self.conserved();
        let mut total = 0;
        for class in [ShareClass::ClassA, ShareClass::ClassB] {
            let sum: i128 = [&self.admin, &self.alice, &self.bob]
                .iter()
                .map(|a| self.token.class_balance(&class, a))
                .sum();
            assert_eq!(sum, self.token.class_supply(&class));
            total += sum;
        }
        assert_eq!(total, self.token.total_supply());
    }
}

#[test]
fn mint_burn_transfer_clawback_and_splits_conserve_exactly() {
    let f = Fixture::new(1000);
    f.conserved();
    f.token.transfer(&f.admin, &f.alice, &101);
    f.token.mint(&f.admin, &f.bob, &303);
    f.conserved();
    f.token.clawback(&f.admin, &f.alice, &11);
    assert_eq!(f.token.balance(&f.admin), 910);
    f.conserved();
    f.token.clawback(&f.admin, &f.admin, &5);
    f.conserved();
    f.token.execute_share_split(&f.admin, &1, &7);
    f.conserved();
    f.token.burn(&f.bob, &3);
    f.token.transfer(&f.alice, &f.alice, &1);
    f.conserved();
    f.token.execute_share_split(&f.admin, &3, &2);
    f.conserved();
}

#[test]
fn rejected_mints_and_burns_leave_supply_and_balances_unchanged() {
    let f = Fixture::new(10);
    assert!(f.token.try_mint(&f.alice, &f.alice, &5).is_err());
    assert!(f.token.try_burn(&f.alice, &1).is_err());
    assert!(f.token.try_mint(&f.admin, &f.alice, &0).is_err());
    assert!(f.token.try_mint(&f.admin, &f.alice, &-5).is_err());
    f.env.set_auths(&[]);
    assert!(f.token.try_mint(&f.admin, &f.alice, &5).is_err());
    assert!(f.token.try_burn(&f.admin, &1).is_err());
    assert_eq!(f.token.total_supply(), 10);
    assert_eq!(f.token.balance(&f.admin), 10);
    f.conserved();
}

#[test]
fn mint_overflow_reverts_both_writes() {
    let f = Fixture::new(i128::MAX);
    assert_eq!(
        f.token.try_mint(&f.admin, &f.alice, &1),
        Err(Ok(Error::Overflow.into()))
    );
    assert_eq!(f.token.balance(&f.alice), 0);
    f.conserved();
}

#[test]
fn class_weights_and_independent_balances() {
    let f = Fixture::classes();
    assert_eq!(f.token.voting_weight(&f.alice), 1000);
    assert_eq!(f.token.voting_weight(&f.bob), 0);
    assert_eq!(f.token.dividend_weight(&f.alice), 100);
    assert_eq!(f.token.dividend_weight(&f.bob), 60);
    assert_eq!(f.token.class_balance(&ShareClass::ClassB, &f.alice), 0);
    f.classes_conserved();
}

#[test]
fn a_transfer_converts_to_b_and_explicit_conversion_is_one_way() {
    let f = Fixture::classes();
    f.token
        .transfer_class(&ShareClass::ClassA, &f.alice, &f.bob, &25);
    assert_eq!(f.token.class_balance(&ShareClass::ClassA, &f.alice), 75);
    assert_eq!(f.token.class_balance(&ShareClass::ClassB, &f.bob), 85);
    assert_eq!(f.token.voting_weight(&f.bob), 0);
    f.token.convert_class(&f.alice, &30);
    assert_eq!(f.token.class_balance(&ShareClass::ClassA, &f.alice), 45);
    assert_eq!(f.token.class_balance(&ShareClass::ClassB, &f.alice), 30);
    assert_eq!(f.token.dividend_weight(&f.alice), 75);
    assert!(f.token.try_convert_class(&f.bob, &1).is_err());
    f.classes_conserved();
}

#[test]
fn self_transfer_keeps_class_and_cannot_manufacture_voting_units() {
    let f = Fixture::classes();
    f.token
        .transfer_class(&ShareClass::ClassA, &f.alice, &f.alice, &100);
    assert_eq!(f.token.class_supply(&ShareClass::ClassA), 100);
    assert_eq!(f.token.voting_weight(&f.alice), 1000);
    f.classes_conserved();
}

#[test]
fn per_class_policy_enforces_freeze_and_optional_a_conversion() {
    let f = Fixture::classes();
    f.token.set_class_policy(
        &f.admin,
        &ShareClass::ClassA,
        &ClassPolicy {
            transfers_enabled: false,
            convert_on_transfer: true,
        },
    );
    assert_eq!(
        f.token
            .try_transfer_class(&ShareClass::ClassA, &f.alice, &f.bob, &1),
        Err(Ok(Error::ClassTransferDisabled.into()))
    );
    f.token.set_class_policy(
        &f.admin,
        &ShareClass::ClassA,
        &ClassPolicy {
            transfers_enabled: true,
            convert_on_transfer: false,
        },
    );
    f.token
        .transfer_class(&ShareClass::ClassA, &f.alice, &f.bob, &10);
    assert_eq!(f.token.voting_weight(&f.bob), 100);
    assert!(f
        .token
        .try_set_class_policy(
            &f.admin,
            &ShareClass::ClassB,
            &ClassPolicy {
                transfers_enabled: true,
                convert_on_transfer: true,
            }
        )
        .is_err());
    f.classes_conserved();
}

#[test]
fn class_paths_enforce_compliance_lockup_pause_and_auth() {
    let f = Fixture::classes();
    GateClient::new(&f.env, &f.gate).block(&f.bob);
    assert_eq!(
        f.token
            .try_transfer_class(&ShareClass::ClassA, &f.alice, &f.bob, &1),
        Err(Ok(Error::RecipientNotCompliant.into()))
    );
    f.token.set_lockup(&f.admin, &f.alice, &10);
    assert_eq!(
        f.token.try_convert_class(&f.alice, &1),
        Err(Ok(Error::Locked.into()))
    );
    f.env.ledger().set_sequence_number(10);
    f.token.convert_class(&f.alice, &1);
    f.token.pause(&f.admin);
    assert_eq!(
        f.token.try_burn_class(&f.alice, &ShareClass::ClassA, &1),
        Err(Ok(Error::Paused.into()))
    );
    f.token.unpause(&f.admin);
    f.env.set_auths(&[]);
    assert!(f.token.try_convert_class(&f.alice, &1).is_err());
    assert!(f
        .token
        .try_mint_class(&f.admin, &ShareClass::ClassA, &f.alice, &1)
        .is_err());
    f.classes_conserved();
}

#[test]
fn legacy_mutations_cannot_create_unclassified_units() {
    let f = Fixture::classes();
    assert!(f.token.try_mint(&f.admin, &f.alice, &1).is_err());
    assert!(f.token.try_transfer(&f.alice, &f.bob, &1).is_err());
    assert!(f.token.try_burn(&f.alice, &1).is_err());
    assert!(f.token.try_clawback(&f.admin, &f.alice, &1).is_err());
    assert!(f.token.try_execute_share_split(&f.admin, &2, &1).is_err());
    assert!(f.token.try_enable_multi_class(&f.admin).is_err());
    f.token.burn_class(&f.alice, &ShareClass::ClassA, &20);
    f.token.burn_class(&f.bob, &ShareClass::ClassB, &10);
    f.classes_conserved();
}

#[test]
fn classes_require_empty_supply_and_bound_voting_arithmetic() {
    let f = Fixture::new(1);
    assert_eq!(
        f.token.try_enable_multi_class(&f.admin),
        Err(Ok(Error::NonZeroSupply.into()))
    );
    f.token.burn(&f.admin, &1);
    f.token.enable_multi_class(&f.admin);
    assert_eq!(
        f.token
            .try_mint_class(&f.admin, &ShareClass::ClassA, &f.alice, &i128::MAX),
        Err(Ok(Error::Overflow.into()))
    );
    f.classes_conserved();
}

#[test]
fn buyback_tender_burn_and_payment_are_atomic_and_finalize_does_not_burn_twice() {
    let f = Fixture::new(100);
    f.token.transfer(&f.admin, &f.alice, &20);
    let stable = f
        .env
        .register_stellar_asset_contract_v2(f.admin.clone())
        .address();
    let payment = token::Client::new(&f.env, &stable);
    token::StellarAssetClient::new(&f.env, &stable).mint(&f.token.address, &100);
    f.token.initiate_buyback(&f.admin, &2, &100, &100, &stable);
    f.token.tender(&f.alice, &10);
    assert_eq!(payment.balance(&f.alice), 20);
    assert_eq!(f.token.total_supply(), 90);
    f.conserved();
    // Not enough stablecoins: every balance/supply/budget write must revert.
    payment.transfer(&f.token.address, &f.admin, &80);
    assert!(f.token.try_tender(&f.alice, &5).is_err());
    assert_eq!(f.token.balance(&f.alice), 10);
    assert_eq!(f.token.total_supply(), 90);
    f.token.finalize_buyback(&f.admin);
    assert_eq!(f.token.total_supply(), 90);
    f.conserved();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn stateful_single_class_supply_is_exact_after_every_call(
        operations in proptest::collection::vec((0u8..7, 0usize..3, 0usize..3, -5i128..500), 1..40)
    ) {
        let f = Fixture::new(1000);
        let holders = [&f.admin, &f.alice, &f.bob];
        for (op, from, to, amount) in operations {
            f.env.budget().reset_default();
            match op {
                0 => { let _ = f.token.try_mint(&f.admin, holders[to], &amount); }
                1 => { let _ = f.token.try_burn(holders[from], &amount); }
                2 => { let _ = f.token.try_transfer(holders[from], holders[to], &amount); }
                3 => { let _ = f.token.try_clawback(&f.admin, holders[from], &amount); }
                4 => { let _ = f.token.try_execute_share_split(&f.admin, &1, &3); }
                5 => { let _ = f.token.try_execute_share_split(&f.admin, &3, &2); }
                _ => { let _ = f.token.try_transfer(holders[from], holders[from], &amount); }
            }
            f.conserved();
            for holder in holders { prop_assert!(f.token.balance(holder) >= 0); }
        }
    }

    #[test]
    fn stateful_classes_always_partition_aggregate_supply_and_balances(
        operations in proptest::collection::vec((0u8..5, any::<bool>(), 0usize..3, 0usize..3, -5i128..200), 1..40)
    ) {
        let f = Fixture::classes();
        let holders = [&f.admin, &f.alice, &f.bob];
        for (op, is_a, from, to, amount) in operations {
            f.env.budget().reset_default();
            let class = if is_a { ShareClass::ClassA } else { ShareClass::ClassB };
            match op {
                0 => { let _ = f.token.try_mint_class(&f.admin, &class, holders[to], &amount); }
                1 => { let _ = f.token.try_burn_class(holders[from], &class, &amount); }
                2 => { let _ = f.token.try_transfer_class(&class, holders[from], holders[to], &amount); }
                3 => { let _ = f.token.try_convert_class(holders[from], &amount); }
                _ => { let _ = f.token.try_transfer_class(&class, holders[from], holders[from], &amount); }
            }
            f.classes_conserved();
            for holder in holders {
                let a = f.token.class_balance(&ShareClass::ClassA, holder);
                let b = f.token.class_balance(&ShareClass::ClassB, holder);
                prop_assert_eq!(a + b, f.token.balance(holder));
                prop_assert_eq!(10 * a, f.token.voting_weight(holder));
                prop_assert_eq!(a + b, f.token.dividend_weight(holder));
            }
        }
    }
}

fn account_from_key(env: &Env, key: [u8; 32]) -> Address {
    Address::try_from_val(
        env,
        &ScVal::Address(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256(key)),
        ))),
    )
    .unwrap()
}

fn permit_nonce(
    env: &Env,
    token: &AssetTokenContractClient<'_>,
    owner: &Address,
    spender: &Address,
) -> u64 {
    env.as_contract(&token.address, || {
        env.storage()
            .persistent()
            .get(&DataKey::PermitNonceV1(owner.clone(), spender.clone()))
            .unwrap_or(0)
    })
}

fn sign_permit(
    env: &Env,
    token: &AssetTokenContractClient<'_>,
    owner: &Address,
    spender: &Address,
    amount: i128,
    deadline: u32,
    key: &[u8; 32],
) -> BytesN<64> {
    let payload = PermitPayload {
        version: 1,
        contract: token.address.clone(),
        network_id: env.ledger().network_id(),
        nonce: permit_nonce(env, token, owner, spender),
        owner: owner.clone(),
        spender: spender.clone(),
        amount,
        deadline_ledger: deadline,
    };
    let digest = Sha256::digest(payload.to_xdr(env).to_alloc_vec());
    let signing_key = SigningKey::from_bytes(key);
    let signature: Signature = signing_key.sign(&digest);
    BytesN::from_array(env, &signature.to_bytes())
}

fn permit_fixture() -> (
    Env,
    AssetTokenContractClient<'static>,
    Address,
    Address,
    Address,
) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|state| state.sequence_number = 10);
    let gate = env.register(Gate, ());
    let token = AssetTokenContractClient::new(&env, &env.register(AssetTokenContract, ()));
    let admin = Address::generate(&env);
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let owner = account_from_key(&env, signing_key.verifying_key().to_bytes());
    let spender = account_from_key(&env, [8u8; 32]);
    let recipient = Address::generate(&env);
    let s = String::from_str(&env, "Equity");
    token.initialize(&admin, &s, &s, &s, &1000, &7, &gate, &s, &0);
    token.mint(&admin, &owner, &500);
    (env, token, owner, spender, recipient)
}

fn err(error: Error) -> soroban_sdk::Error {
    error.into()
}

#[test]
fn permit_enables_transfer_from_and_advances_nonce() {
    let (env, token, owner, spender, recipient) = permit_fixture();
    let signature = sign_permit(&env, &token, &owner, &spender, 200, 1000, &[7u8; 32]);

    token.permit(&owner, &spender, &200, &1000, &signature);
    assert_eq!(token.allowance(&owner, &spender), 200);
    assert_eq!(permit_nonce(&env, &token, &owner, &spender), 1);

    token.transfer_from(&spender, &owner, &recipient, &150);
    assert_eq!(token.balance(&owner), 350);
    assert_eq!(token.balance(&recipient), 150);
    assert_eq!(token.allowance(&owner, &spender), 50);
    assert!(token
        .try_permit(&owner, &spender, &200, &1000, &signature)
        .is_err());
}

#[test]
fn permit_rejects_expired_deadline() {
    let (env, token, owner, spender, _) = permit_fixture();
    let signature = sign_permit(&env, &token, &owner, &spender, 200, 0, &[7u8; 32]);
    assert_eq!(
        token.try_permit(&owner, &spender, &200, &0, &signature),
        Err(Ok(err(Error::PermitExpired)))
    );
}

#[test]
fn transfer_from_enforces_allowance_expiry_and_amount() {
    let (_env, token, owner, spender, recipient) = permit_fixture();
    token.approve(&owner, &spender, &100, &1000);
    token.transfer_from(&spender, &owner, &recipient, &100);
    assert_eq!(token.allowance(&owner, &spender), 0);
    assert_eq!(
        token.try_transfer_from(&spender, &owner, &recipient, &1),
        Err(Ok(err(Error::InsufficientAllowance)))
    );

    token.approve(&owner, &spender, &100, &0);
    assert_eq!(token.allowance(&owner, &spender), 0);
    assert_eq!(
        token.try_transfer_from(&spender, &owner, &recipient, &1),
        Err(Ok(err(Error::AllowanceExpired)))
    );
}

#[test]
fn hybrid_pq_mint_auth_replay_protection_and_cost_profile() {
    use tessera_common::post_quantum::{
        self, HybridPqProof, MlDsaOracleAttestation, SecurityLevel, VerificationMode,
        ML_DSA_L3_PK_BYTES,
    };

    let f = Fixture::new(0);
    let env = &f.env;
    let token = &f.token;
    let admin = &f.admin;
    let recipient = &f.alice;
    env.ledger().set_sequence_number(50);

    let oracle_sk = SigningKey::from_bytes(&[0x44; 32]);
    let oracle_pk = BytesN::from_array(env, &oracle_sk.verifying_key().to_bytes());
    token.configure_pq_oracle(
        admin,
        &oracle_pk,
        &VerificationMode::HybridOracleAttestation,
    );

    let issuer_sk = SigningKey::from_bytes(&[0x55; 32]);
    let issuer_pk = BytesN::from_array(env, &issuer_sk.verifying_key().to_bytes());
    let mut ml_pk = Bytes::new(env);
    for _ in 0..ML_DSA_L3_PK_BYTES {
        ml_pk.push_back(0xD3);
    }
    let key_hash = token.register_pq_key(admin, &issuer_pk, &ml_pk, &SecurityLevel::L3);

    let mint_amount: i128 = 500_000;
    let tx_hash = token.pq_mint_tx_hash(recipient, &mint_amount);

    let make_proof = |nonce: u64, expiry: u32| -> HybridPqProof {
        extern crate alloc;
        let classical_msg =
            post_quantum::classical_signing_payload(env, &key_hash, &tx_hash, nonce, expiry);
        let mut raw_c = alloc::vec![0u8; classical_msg.len() as usize];
        classical_msg.copy_into_slice(&mut raw_c);
        let ed25519_signature = BytesN::from_array(env, &issuer_sk.sign(&raw_c).to_bytes());

        let mut attestation = MlDsaOracleAttestation {
            key_hash: key_hash.clone(),
            level: SecurityLevel::L3,
            tx_hash: tx_hash.clone(),
            nonce,
            expiry_ledger: expiry,
            oracle_signature: BytesN::from_array(env, &[0u8; 64]),
        };
        let attest_msg = post_quantum::oracle_attestation_payload(env, &attestation);
        let mut raw_a = alloc::vec![0u8; attest_msg.len() as usize];
        attest_msg.copy_into_slice(&mut raw_a);
        attestation.oracle_signature = BytesN::from_array(env, &oracle_sk.sign(&raw_a).to_bytes());

        HybridPqProof {
            ed25519_signature,
            attestation,
        }
    };

    // Expired attestation fails.
    let expired = make_proof(1, 49);
    assert_eq!(
        token.try_mint_with_pq_auth(admin, recipient, &mint_amount, &expired),
        Err(Ok(err(Error::PqAttestationExpired)))
    );

    // Valid L3 hybrid PQ mint succeeds well within Soroban CPU budget.
    let proof = make_proof(1, 200);
    env.cost_estimate().budget().reset_unlimited();
    token.mint_with_pq_auth(admin, recipient, &mint_amount, &proof);
    let cpu = env.cost_estimate().budget().cpu_instruction_cost();
    assert!(
        cpu < 10_000_000,
        "mint_with_pq_auth used {cpu} CPU instructions"
    );
    assert_eq!(token.balance(recipient), mint_amount);

    // Replay with the same nonce is rejected.
    assert_eq!(
        token.try_mint_with_pq_auth(admin, recipient, &mint_amount, &proof),
        Err(Ok(err(Error::PqReplayDetected)))
    );
}

#[test]
fn partial_freeze_limits_transfers_and_preserves_full_balance_for_dividends() {
    let f = Fixture::new(1_000);
    f.token.transfer(&f.admin, &f.alice, &1_000);
    let case_id = BytesN::from_array(&f.env, &[0xA1; 32]);

    // Freeze 600 of Alice's 1,000 shares under court order.
    f.token.freeze_partial(&f.admin, &f.alice, &600, &case_id);
    assert_eq!(f.token.balance(&f.alice), 1_000);
    assert_eq!(f.token.frozen_balance(&f.alice), 600);
    assert_eq!(f.token.available_balance(&f.alice), 400);
    assert_eq!(f.token.total_supply(), 1_000);

    // Transferring more than available (401 > 400) is blocked with BalanceFrozen.
    assert_eq!(
        f.token.try_transfer(&f.alice, &f.bob, &401),
        Err(Ok(err(Error::BalanceFrozen)))
    );
    // Burning more than available is also blocked.
    assert_eq!(
        f.token.try_burn(&f.alice, &401),
        Err(Ok(err(Error::BalanceFrozen)))
    );

    // Transferring the exact available balance (400) succeeds.
    f.token.transfer(&f.alice, &f.bob, &400);
    assert_eq!(f.token.balance(&f.alice), 600);
    assert_eq!(f.token.frozen_balance(&f.alice), 600);
    assert_eq!(f.token.available_balance(&f.alice), 0);
    assert_eq!(f.token.balance(&f.bob), 400);
    assert_eq!(f.token.total_supply(), 1_000);
}

#[test]
fn dual_control_clawback_enforces_guardian_approval_timelock_and_supply_conservation() {
    let f = Fixture::new(1_000);
    f.env.ledger().set_sequence_number(100);
    f.token.transfer(&f.admin, &f.alice, &1_000);

    let guardian = Address::generate(&f.env);
    let treasury = Address::generate(&f.env);
    f.token.configure_clawback(&f.admin, &guardian, &50);

    // Partially freeze 700 shares of Alice first.
    let case_id = BytesN::from_array(&f.env, &[0xB2; 32]);
    f.token.freeze_partial(&f.admin, &f.alice, &700, &case_id);

    let cid = String::from_str(&f.env, "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi");
    let prop_id = f
        .token
        .propose_clawback(&f.admin, &f.alice, &treasury, &600, &cid);

    // Cannot execute before guardian approval.
    assert_eq!(
        f.token.try_execute_clawback(&f.admin, &prop_id),
        Err(Ok(err(Error::ClawbackNotApproved)))
    );

    // Non-guardian cannot approve.
    assert_eq!(
        f.token.try_approve_clawback(&f.bob, &prop_id),
        Err(Ok(err(Error::Unauthorized)))
    );

    // Guardian approves at ledger 100 -> executable at ledger 150.
    f.token.approve_clawback(&guardian, &prop_id);
    let prop = f.token.get_clawback_proposal(&prop_id).unwrap();
    assert_eq!(prop.status, ClawbackStatus::Approved);
    assert_eq!(prop.executable_at_ledger, 150);

    // Cannot execute before dispute timelock expires.
    f.env.ledger().set_sequence_number(149);
    assert_eq!(
        f.token.try_execute_clawback(&f.admin, &prop_id),
        Err(Ok(err(Error::ClawbackTimelockActive)))
    );

    // Execute at ledger 150: moves 600 shares, preserves total_supply, clamps frozen_balance to 400.
    f.env.ledger().set_sequence_number(150);
    f.token.execute_clawback(&f.admin, &prop_id);
    assert_eq!(f.token.balance(&f.alice), 400);
    assert_eq!(f.token.balance(&treasury), 600);
    assert_eq!(f.token.total_supply(), 1_000);
    assert_eq!(f.token.frozen_balance(&f.alice), 400);
    assert_eq!(f.token.available_balance(&f.alice), 0);
    assert_eq!(
        f.token.get_clawback_proposal(&prop_id).unwrap().status,
        ClawbackStatus::Executed
    );

    // Cancellation during dispute window blocks execution.
    let prop2 = f
        .token
        .propose_clawback(&f.admin, &f.alice, &treasury, &200, &cid);
    f.token.approve_clawback(&guardian, &prop2);
    f.token.cancel_clawback(&guardian, &prop2);
    f.env.ledger().set_sequence_number(300);
    assert_eq!(
        f.token.try_execute_clawback(&f.admin, &prop2),
        Err(Ok(err(Error::ClawbackNotApproved)))
    );
}
