use crate::{ClaimProof, DividendContract, DividendContractClient, Error, RootSlot};
use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::Address as _,
    xdr::{AccountId, PublicKey, ScAddress, ScVal, Uint256},
    Address, Bytes, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};

fn account(env: &Env, seed: u8) -> Address {
    Address::try_from_val(
        env,
        &ScVal::Address(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256([seed; 32])),
        ))),
    )
    .unwrap()
}
use tessera_cap_table::{CapTableContract, CapTableContractClient};

fn err(error: Error) -> soroban_sdk::Error {
    error.into()
}

#[derive(Clone)]
#[contracttype]
enum TokenKey {
    Supply,
    Balance(Address),
}

#[contract]
struct MockToken;

#[contractimpl]
impl MockToken {
    pub fn initialize(env: Env, owner: Address, supply: i128, balance: i128) {
        env.storage().instance().set(&TokenKey::Supply, &supply);
        env.storage()
            .persistent()
            .set(&TokenKey::Balance(owner), &balance);
    }

    pub fn balance(env: Env, holder: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&TokenKey::Balance(holder))
            .unwrap_or(0)
    }

    pub fn total_supply(env: Env) -> i128 {
        env.storage().instance().get(&TokenKey::Supply).unwrap_or(0)
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let from_balance = Self::balance(env.clone(), from.clone());
        let to_balance = Self::balance(env.clone(), to.clone());
        assert!(amount > 0 && from_balance >= amount);
        env.storage()
            .persistent()
            .set(&TokenKey::Balance(from), &(from_balance - amount));
        env.storage()
            .persistent()
            .set(&TokenKey::Balance(to), &(to_balance + amount));
    }

    pub fn mint(env: Env, to: Address, amount: i128) {
        let balance = Self::balance(env.clone(), to.clone());
        env.storage()
            .persistent()
            .set(&TokenKey::Balance(to), &(balance + amount));
    }
}

#[contract]
struct MockAmm;

#[contractimpl]
impl MockAmm {
    pub fn swap_exact_in(
        env: Env,
        token_in: Address,
        token_out: Address,
        amount_in: i128,
        min_amount_out: i128,
        payer: Address,
        recipient: Address,
    ) -> i128 {
        let amm = env.current_contract_address();
        let args: Vec<Val> = (payer, amm, amount_in).into_val(&env);
        let _: () = env.invoke_contract(&token_in, &Symbol::new(&env, "transfer"), args);

        let amount_out = amount_in * 2;
        assert!(amount_out >= min_amount_out);
        let args: Vec<Val> = (recipient, amount_out).into_val(&env);
        let _: () = env.invoke_contract(&token_out, &Symbol::new(&env, "mint"), args);
        amount_out
    }
}

#[test]
fn opted_in_claim_swaps_and_records_acquisition() {
    let env = Env::default();
    env.mock_all_auths_allowing_non_root_auth();
    let admin = Address::generate(&env);
    let holder = Address::generate(&env);
    let stable = env.register(MockToken, ());
    let asset = env.register(MockToken, ());
    let amm = env.register(MockAmm, ());
    let cap_table_id = env.register(CapTableContract, ());
    let cap_table = CapTableContractClient::new(&env, &cap_table_id);

    MockTokenClient::new(&env, &stable).initialize(&admin, &10_000, &10_000);
    MockTokenClient::new(&env, &asset).initialize(&holder, &1_000, &1_000);

    let dividend_id = env.register(DividendContract, ());
    let dividend = DividendContractClient::new(&env, &dividend_id);
    dividend.initialize(&admin);
    cap_table.initialize(&admin);
    cap_table.set_drip_registrar(&admin, &dividend_id);
    dividend.configure_drip(&admin, &amm, &cap_table_id);
    let distribution_id = dividend.create_distribution(&admin, &asset, &stable, &100);
    dividend.set_drip_preference(&holder, &true);

    dividend.claim_legacy(&distribution_id, &holder);

    assert_eq!(MockTokenClient::new(&env, &asset).balance(&holder), 1_200);
    assert_eq!(cap_table.drip_acquisitions(&asset, &holder), 200);
    assert!(dividend.has_claimed(&distribution_id, &holder));
    assert_eq!(dividend.get_distribution(&distribution_id).distributed, 100);
}

#[test]
fn preference_is_opt_in_by_default_and_can_be_disabled() {
    let env = Env::default();
    env.mock_all_auths_allowing_non_root_auth();
    let admin = Address::generate(&env);
    let holder = Address::generate(&env);
    let contract = env.register(DividendContract, ());
    let client = DividendContractClient::new(&env, &contract);
    client.initialize(&admin);

    assert!(!client.get_drip_preference(&holder));
    client.set_drip_preference(&holder, &true);
    assert!(client.get_drip_preference(&holder));
    client.set_drip_preference(&holder, &false);
    assert!(!client.get_drip_preference(&holder));
}

const LEAF_DOMAIN: &[u8; 24] = b"tessera-dividend-leaf-v1";
const NODE_DOMAIN: &[u8; 24] = b"tessera-dividend-node-v1";

fn holder_key(env: &Env, holder: &Address) -> BytesN<32> {
    match ScVal::from(holder.clone()) {
        ScVal::Address(ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
            Uint256(key),
        )))) => BytesN::from_array(env, &key),
        _ => panic!("test holder must be an account address"),
    }
}

fn leaf_hash(
    env: &Env,
    distribution_id: u64,
    leaf_index: u32,
    holder: &Address,
    entitlement: i128,
) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_array(env, LEAF_DOMAIN));
    preimage.append(&Bytes::from_array(env, &distribution_id.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &leaf_index.to_be_bytes()));
    preimage.append(&holder_key(env, holder).into());
    preimage.append(&Bytes::from_array(env, &entitlement.to_be_bytes()));
    env.crypto().sha256(&preimage).into()
}

fn node_hash(env: &Env, left: &BytesN<32>, right: &BytesN<32>) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_array(env, NODE_DOMAIN));
    preimage.append(&left.clone().into());
    preimage.append(&right.clone().into());
    env.crypto().sha256(&preimage).into()
}

fn merkle_tree(
    env: &Env,
    distribution_id: u64,
    leaves: &[(Address, i128)],
) -> (BytesN<32>, Vec<Vec<BytesN<32>>>) {
    let mut levels: Vec<Vec<BytesN<32>>> = Vec::new(env);
    let mut level = Vec::new(env);
    for (index, (holder, entitlement)) in leaves.iter().enumerate() {
        level.push_back(leaf_hash(
            env,
            distribution_id,
            index as u32,
            holder,
            *entitlement,
        ));
    }
    levels.push_back(level.clone());

    while level.len() > 1 {
        let mut next = Vec::new(env);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push_back(node_hash(
                    env,
                    &level.get(i).unwrap(),
                    &level.get(i + 1).unwrap(),
                ));
            } else {
                next.push_back(level.get(i).unwrap());
            }
            i += 2;
        }
        level = next;
        levels.push_back(level.clone());
    }

    let mut proofs: Vec<Vec<BytesN<32>>> = Vec::new(env);
    for leaf_index in 0..leaves.len() as u32 {
        let mut siblings = Vec::new(env);
        let mut index = leaf_index;
        for level in levels
            .iter()
            .take(usize::try_from(levels.len() - 1).unwrap())
        {
            let sibling = index ^ 1;
            if sibling < level.len() {
                siblings.push_back(level.get(sibling).unwrap());
            }
            index /= 2;
        }
        proofs.push_back(siblings);
    }

    let root = levels.get(levels.len() - 1).unwrap().get(0).unwrap();
    (root, proofs)
}

fn setup_distribution(total: i128) -> (Env, Address, Address, Address, Address, u64) {
    let env = Env::default();
    env.mock_all_auths_allowing_non_root_auth();
    let admin = Address::generate(&env);
    let h1 = account(&env, 1);
    let h2 = account(&env, 2);
    let asset = env.register(MockToken, ());
    let stable = env.register(MockToken, ());
    MockTokenClient::new(&env, &stable).initialize(&admin, &1_000_000, &1_000_000);
    MockTokenClient::new(&env, &asset).initialize(&h1, &1_000, &1_000);
    let dividend_id = env.register(DividendContract, ());
    let dividend = DividendContractClient::new(&env, &dividend_id);
    dividend.initialize(&admin);
    let distribution_id = dividend.create_distribution(&admin, &asset, &stable, &total);
    (env, admin, h1, h2, dividend_id, distribution_id)
}

#[test]
fn merkle_claim_pays_once_and_tracks_paid_deltas() {
    let (env, admin, h1, h2, dividend_id, id) = setup_distribution(200);
    let dividend = DividendContractClient::new(&env, &dividend_id);
    let leaves = [(h1.clone(), 120i128), (h2.clone(), 80i128)];
    let (root, proofs) = merkle_tree(&env, id, &leaves);

    dividend.set_root(&admin, &id, &root, &2, &1000, &200);
    assert_eq!(dividend.get_root(), root);
    assert_eq!(dividend.get_root_cache(), root);
    assert_eq!(
        dividend
            .get_root_meta(&RootSlot::Current)
            .unwrap()
            .leaf_count,
        2
    );

    let proof = ClaimProof {
        distribution_id: id,
        holder: h1.clone(),
        entitlement: 120,
        siblings: proofs.get(0).unwrap(),
    };
    assert_eq!(dividend.claim(&proof, &0), 120);
    assert!(dividend.merkle_claimed(&id, &h1));
    assert_eq!(dividend.merkle_paid(&id, &h1), 120);
    assert_eq!(dividend.get_distribution(&id).distributed, 120);
    assert_eq!(
        dividend.try_claim(&proof, &0),
        Err(Ok(err(Error::AlreadyClaimed)))
    );

    let proof2 = ClaimProof {
        distribution_id: id,
        holder: h2.clone(),
        entitlement: 80,
        siblings: proofs.get(1).unwrap(),
    };
    assert_eq!(dividend.claim(&proof2, &1), 80);
    assert!(dividend.get_distribution(&id).completed);
    assert_eq!(dividend.get_distribution(&id).distributed, 200);
}

#[test]
fn merkle_root_rotation_keeps_previous_root_claimable() {
    let (env, admin, h1, h2, dividend_id, id) = setup_distribution(250);
    let dividend = DividendContractClient::new(&env, &dividend_id);
    let leaves_a = [(h1.clone(), 100i128), (h2.clone(), 100i128)];
    let leaves_b = [(h1.clone(), 150i128), (h2.clone(), 50i128)];
    let (root_a, proofs_a) = merkle_tree(&env, id, &leaves_a);
    let (root_b, proofs_b) = merkle_tree(&env, id, &leaves_b);

    dividend.set_root(&admin, &id, &root_a, &2, &1000, &200);
    dividend.rotate_root(&admin, &id, &root_b, &2, &2000, &200);
    assert_eq!(
        dividend.get_root_meta(&RootSlot::Previous).unwrap().root,
        root_a
    );
    assert_eq!(dividend.get_root(), root_b);

    let old_h1 = ClaimProof {
        distribution_id: id,
        holder: h1.clone(),
        entitlement: 100,
        siblings: proofs_a.get(0).unwrap(),
    };
    let old_h2 = ClaimProof {
        distribution_id: id,
        holder: h2.clone(),
        entitlement: 100,
        siblings: proofs_a.get(1).unwrap(),
    };
    let new_h1 = ClaimProof {
        distribution_id: id,
        holder: h1.clone(),
        entitlement: 150,
        siblings: proofs_b.get(0).unwrap(),
    };

    assert_eq!(dividend.claim(&old_h1, &0), 100);
    assert_eq!(dividend.claim(&old_h2, &1), 100);
    assert_eq!(dividend.claim(&new_h1, &0), 50);
    assert_eq!(dividend.merkle_paid(&id, &h1), 150);
    assert_eq!(dividend.merkle_paid(&id, &h2), 100);
    assert_eq!(dividend.get_distribution(&id).distributed, 250);
}

#[test]
fn merkle_claim_rejects_invalid_proofs_and_roots() {
    let (env, admin, h1, h2, dividend_id, id) = setup_distribution(100);
    let dividend = DividendContractClient::new(&env, &dividend_id);
    let leaves = [(h1.clone(), 100i128), (h2.clone(), 80i128)];
    let (root, proofs) = merkle_tree(&env, id, &leaves);
    dividend.set_root(&admin, &id, &root, &2, &1000, &180);

    let bad_index = ClaimProof {
        distribution_id: id,
        holder: h1.clone(),
        entitlement: 100,
        siblings: proofs.get(0).unwrap(),
    };
    assert_eq!(
        dividend.try_claim(&bad_index, &1),
        Err(Ok(err(Error::InvalidMerkleProof)))
    );

    let bad_amount = ClaimProof {
        distribution_id: id,
        holder: h1.clone(),
        entitlement: 101,
        siblings: proofs.get(0).unwrap(),
    };
    assert_eq!(
        dividend.try_claim(&bad_amount, &0),
        Err(Ok(err(Error::InvalidMerkleProof)))
    );

    let contract_holder = ClaimProof {
        distribution_id: id,
        holder: env.register(MockToken, ()),
        entitlement: 100,
        siblings: proofs.get(0).unwrap(),
    };
    assert_eq!(
        dividend.try_claim(&contract_holder, &0),
        Err(Ok(err(Error::InvalidClaimHolder)))
    );

    assert_eq!(
        dividend.try_set_root(
            &admin,
            &id,
            &BytesN::from_array(&env, &[0u8; 32]),
            &2,
            &1000,
            &180,
        ),
        Err(Ok(err(Error::InvalidMerkleRoot)))
    );
    assert_eq!(
        dividend.try_set_root(&admin, &id, &root, &2, &1000, &180),
        Err(Ok(err(Error::InvalidMerkleRoot)))
    );
}

#[test]
fn merkle_golden_vector_matches_offchain_generator() {
    let env = Env::default();
    let h1 = account(&env, 1);
    let h2 = account(&env, 2);
    let (root, _) = merkle_tree(&env, 0, &[(h1, 120i128), (h2, 80i128)]);
    assert_eq!(
        root,
        BytesN::from_array(
            &env,
            &[
                0xd4, 0x24, 0x9b, 0xc0, 0x24, 0xe1, 0x93, 0x72, 0x78, 0x70, 0xf9, 0xf2, 0xa8, 0xf2,
                0xbf, 0x6b, 0xb3, 0x24, 0x78, 0xce, 0xf8, 0x43, 0x31, 0xb5, 0x18, 0xa4, 0xb5, 0x76,
                0x05, 0x2c, 0xc0, 0xcf,
            ],
        )
    );
}

#[test]
fn merkle_claims_handle_non_power_of_two_leaf_counts() {
    let (env, admin, h1, h2, dividend_id, id) = setup_distribution(300);
    let dividend = DividendContractClient::new(&env, &dividend_id);
    let h3 = account(&env, 3);
    let leaves = [(h1, 100i128), (h2, 100i128), (h3, 100i128)];
    let (root, proofs) = merkle_tree(&env, id, &leaves);
    dividend.set_root(&admin, &id, &root, &3, &1000, &300);

    for (index, (holder, entitlement)) in leaves.iter().enumerate() {
        let due = dividend.claim(
            &ClaimProof {
                distribution_id: id,
                holder: holder.clone(),
                entitlement: *entitlement,
                siblings: proofs.get(u32::try_from(index).unwrap()).unwrap(),
            },
            &u32::try_from(index).unwrap(),
        );
        assert_eq!(due, *entitlement);
    }
    assert_eq!(dividend.get_distribution(&id).distributed, 300);
}

// ===========================================================================
// Issue #541: Multi-currency Merkle distributions, escheatment & estate claims
// ===========================================================================

#[contract]
struct MockComplianceGate;

#[contractimpl]
impl MockComplianceGate {
    pub fn is_allowed(env: Env, who: Address) -> bool {
        !env.storage()
            .persistent()
            .get::<Address, bool>(&who)
            .unwrap_or(false)
    }

    pub fn deny(env: Env, who: Address) {
        env.storage().persistent().set(&who, &true);
    }
}

fn build_multi_tree(
    env: &Env,
    distribution_id: u64,
    leaves: &[(Address, Address, i128, u32)],
) -> (BytesN<32>, Vec<Vec<BytesN<32>>>) {
    let mut levels: Vec<Vec<BytesN<32>>> = Vec::new(env);
    let mut level: Vec<BytesN<32>> = Vec::new(env);
    for (idx, (holder, token, gross, tax_bps)) in leaves.iter().enumerate() {
        level.push_back(crate::multi_leaf_hash(
            env,
            distribution_id,
            u32::try_from(idx).unwrap(),
            holder,
            token,
            *gross,
            *tax_bps,
        ));
    }
    levels.push_back(level.clone());

    while level.len() > 1 {
        let mut next: Vec<BytesN<32>> = Vec::new(env);
        let mut i = 0u32;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push_back(crate::merkle_node_hash(
                    env,
                    &level.get(i).unwrap(),
                    &level.get(i + 1).unwrap(),
                ));
            } else {
                next.push_back(level.get(i).unwrap());
            }
            i += 2;
        }
        level = next;
        levels.push_back(level.clone());
    }

    let mut proofs: Vec<Vec<BytesN<32>>> = Vec::new(env);
    for leaf_idx in 0..u32::try_from(leaves.len()).unwrap() {
        let mut siblings: Vec<BytesN<32>> = Vec::new(env);
        let mut idx = leaf_idx;
        for lvl_i in 0..(levels.len() - 1) {
            let lvl = levels.get(lvl_i).unwrap();
            let sib = idx ^ 1;
            if sib < lvl.len() {
                siblings.push_back(lvl.get(sib).unwrap());
            }
            idx /= 2;
        }
        proofs.push_back(siblings);
    }

    let root = levels.get(levels.len() - 1).unwrap().get(0).unwrap();
    (root, proofs)
}

#[test]
fn multi_currency_distribution_with_tax_and_escheatment_conserves_funds() {
    use soroban_sdk::testutils::Ledger as _;
    use crate::{MultiCurrencyClaimProof, TokenAllocation};

    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_sequence_number(100);

    let admin = Address::generate(&env);
    let h1 = account(&env, 11);
    let h2 = account(&env, 12);
    let h3 = account(&env, 13);
    let custodian = Address::generate(&env);
    let treasury = Address::generate(&env);

    let asset = env.register(MockToken, ());
    let usdc = env.register(MockToken, ());
    let eurc = env.register(MockToken, ());
    MockTokenClient::new(&env, &usdc).initialize(&admin, &10_000, &10_000);
    MockTokenClient::new(&env, &eurc).initialize(&admin, &10_000, &10_000);

    let dividend_id = env.register(DividendContract, ());
    let dividend = DividendContractClient::new(&env, &dividend_id);
    dividend.initialize(&admin);

    // Distribution ID 0 will have 3 leaves across USDC (total 1500) and EURC (total 800).
    let leaves = [
        (h1.clone(), usdc.clone(), 1_000i128, 1_500u32), // 15% tax -> 850 net, 150 tax
        (h2.clone(), eurc.clone(), 800i128, 2_500u32),   // 25% tax -> 600 net, 200 tax
        (h3.clone(), usdc.clone(), 500i128, 1_000u32),   // unclaimed -> escheated
    ];
    let (root, proofs) = build_multi_tree(&env, 0, &leaves);

    let mut allocs = Vec::new(&env);
    allocs.push_back(TokenAllocation {
        token: usdc.clone(),
        total_amount: 1_500,
    });
    allocs.push_back(TokenAllocation {
        token: eurc.clone(),
        total_amount: 800,
    });

    let dist_id = dividend.create_multi_currency_distribution(
        &admin,
        &asset,
        &allocs,
        &root,
        &3,
        &400,
        &500,
        &custodian,
        &treasury,
    );
    assert_eq!(dist_id, 0);

    // Claim leaf 0 (USDC) and leaf 1 (EURC).
    let p0 = MultiCurrencyClaimProof {
        distribution_id: dist_id,
        holder: h1.clone(),
        payout_token: usdc.clone(),
        gross_amount: 1_000,
        tax_bps: 1_500,
        siblings: proofs.get(0).unwrap(),
    };
    let out0 = dividend.claim_multi_currency(&p0, &0);
    assert_eq!(out0.net_amount, 850);
    assert_eq!(out0.tax_withheld, 150);

    // Replay is rejected.
    assert_eq!(
        dividend.try_claim_multi_currency(&p0, &0),
        Err(Ok(err(Error::AlreadyClaimed)))
    );

    let p1 = MultiCurrencyClaimProof {
        distribution_id: dist_id,
        holder: h2.clone(),
        payout_token: eurc.clone(),
        gross_amount: 800,
        tax_bps: 2_500,
        siblings: proofs.get(1).unwrap(),
    };
    let out1 = dividend.claim_multi_currency(&p1, &1);
    assert_eq!(out1.net_amount, 600);
    assert_eq!(out1.tax_withheld, 200);

    // Escheatment before deadline fails.
    let manifest = BytesN::from_array(&env, &[0xAB; 32]);
    assert_eq!(
        dividend.try_sweep_escheatment(&admin, &dist_id, &manifest),
        Err(Ok(err(Error::EscheatmentNotReached)))
    );

    // Advance past escheatment_deadline_ledger and sweep atomically.
    env.ledger().set_sequence_number(500);
    let receipt = dividend.sweep_escheatment(&admin, &dist_id, &manifest);
    assert_eq!(receipt.unclaimed_manifest_hash, manifest);
    assert_eq!(receipt.custodian_escrow, custodian);

    // Exact token balance conservation across USDC and EURC.
    let usdc_client = MockTokenClient::new(&env, &usdc);
    let eurc_client = MockTokenClient::new(&env, &eurc);
    assert_eq!(usdc_client.balance(&h1), 850);
    assert_eq!(usdc_client.balance(&treasury), 150);
    assert_eq!(usdc_client.balance(&custodian), 500);
    assert_eq!(usdc_client.balance(&dividend_id), 0);

    assert_eq!(eurc_client.balance(&h2), 600);
    assert_eq!(eurc_client.balance(&treasury), 200);
    assert_eq!(eurc_client.balance(&custodian), 0);
    assert_eq!(eurc_client.balance(&dividend_id), 0);

    // Further claims and second escheatment are rejected.
    let p2 = MultiCurrencyClaimProof {
        distribution_id: dist_id,
        holder: h3.clone(),
        payout_token: usdc.clone(),
        gross_amount: 500,
        tax_bps: 1_000,
        siblings: proofs.get(2).unwrap(),
    };
    assert_eq!(
        dividend.try_claim_multi_currency(&p2, &2),
        Err(Ok(err(Error::AlreadyEscheated)))
    );
    assert_eq!(
        dividend.try_sweep_escheatment(&admin, &dist_id, &manifest),
        Err(Ok(err(Error::AlreadyEscheated)))
    );
}

#[test]
fn claim_for_estate_enforces_transfer_agent_multisig_and_compliance() {
    use soroban_sdk::testutils::Ledger as _;
    use crate::{MultiCurrencyClaimProof, TokenAllocation};

    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_sequence_number(50);

    let admin = Address::generate(&env);
    let deceased = account(&env, 21);
    let heir = account(&env, 22);
    let denied_heir = account(&env, 23);
    let agent1 = Address::generate(&env);
    let agent2 = Address::generate(&env);
    let agent3 = Address::generate(&env);
    let custodian = Address::generate(&env);
    let treasury = Address::generate(&env);

    let compliance_id = env.register(MockComplianceGate, ());
    MockComplianceGateClient::new(&env, &compliance_id).deny(&denied_heir);

    let asset = env.register(MockToken, ());
    let usdc = env.register(MockToken, ());
    MockTokenClient::new(&env, &usdc).initialize(&admin, &5_000, &5_000);

    let dividend_id = env.register(DividendContract, ());
    let dividend = DividendContractClient::new(&env, &dividend_id);
    dividend.initialize(&admin);

    let mut agents = Vec::new(&env);
    agents.push_back(agent1.clone());
    agents.push_back(agent2.clone());
    agents.push_back(agent3.clone());
    dividend.configure_transfer_agent_multisig(&admin, &compliance_id, &agents, &2);

    let leaves = [(deceased.clone(), usdc.clone(), 2_000i128, 2_000u32)];
    let (root, proofs) = build_multi_tree(&env, 0, &leaves);
    let mut allocs = Vec::new(&env);
    allocs.push_back(TokenAllocation {
        token: usdc.clone(),
        total_amount: 2_000,
    });
    let dist_id = dividend.create_multi_currency_distribution(
        &admin,
        &asset,
        &allocs,
        &root,
        &1,
        &300,
        &400,
        &custodian,
        &treasury,
    );

    let proof = MultiCurrencyClaimProof {
        distribution_id: dist_id,
        holder: deceased.clone(),
        payout_token: usdc.clone(),
        gross_amount: 2_000,
        tax_bps: 2_000,
        siblings: proofs.get(0).unwrap(),
    };
    let legal_hash = BytesN::from_array(&env, &[0x77; 32]);

    // 1-of-2 approver fails threshold check.
    let mut one_approver = Vec::new(&env);
    one_approver.push_back(agent1.clone());
    assert_eq!(
        dividend.try_claim_for_estate(
            &deceased,
            &heir,
            &legal_hash,
            &proof,
            &0,
            &one_approver,
        ),
        Err(Ok(err(Error::InsufficientApprovals)))
    );

    // Non-compliant claimant is rejected even with 2-of-3 transfer agents.
    let mut two_approvers = Vec::new(&env);
    two_approvers.push_back(agent1.clone());
    two_approvers.push_back(agent2.clone());
    assert_eq!(
        dividend.try_claim_for_estate(
            &deceased,
            &denied_heir,
            &legal_hash,
            &proof,
            &0,
            &two_approvers,
        ),
        Err(Ok(err(Error::ComplianceDenied)))
    );

    // Valid 2-of-3 estate claim routes net payout to `heir` and tax to `treasury`.
    let out = dividend.claim_for_estate(
        &deceased,
        &heir,
        &legal_hash,
        &proof,
        &0,
        &two_approvers,
    );
    assert_eq!(out.net_amount, 1_600);
    assert_eq!(out.tax_withheld, 400);

    let usdc_client = MockTokenClient::new(&env, &usdc);
    assert_eq!(usdc_client.balance(&heir), 1_600);
    assert_eq!(usdc_client.balance(&deceased), 0);
    assert_eq!(usdc_client.balance(&treasury), 400);

    let rec = dividend.get_estate_claim(&dist_id, &0).unwrap();
    assert_eq!(rec.claimant, heir);
    assert_eq!(rec.legal_proof_hash, legal_hash);
}
