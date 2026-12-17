use proptest::prelude::*;
use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{Address as _, Ledger as _},
    xdr::{AccountId, PublicKey, ScAddress, ScVal, Uint256},
    Address, Bytes, BytesN, Env, TryFromVal,
};
use tessera_dividend::{
    merkle_node_hash, multi_leaf_hash, ClaimProof, DividendContract, DividendContractClient,
    MultiCurrencyClaimProof, TokenAllocation,
};

const LEAF_DOMAIN: &[u8; 24] = b"tessera-dividend-leaf-v1";
const NODE_DOMAIN: &[u8; 24] = b"tessera-dividend-node-v1";

#[contract]
pub struct MockPaymentToken;

#[contractimpl]
impl MockPaymentToken {
    pub fn transfer(_env: Env, _from: Address, _to: Address, _amount: i128) {}
}

fn account(env: &Env, key: [u8; 32]) -> Address {
    Address::try_from_val(
        env,
        &ScVal::Address(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256(key)),
        ))),
    )
    .unwrap()
}

fn holder_key(env: &Env, holder: &Address) -> BytesN<32> {
    match ScVal::from(holder.clone()) {
        ScVal::Address(ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
            Uint256(key),
        )))) => BytesN::from_array(env, &key),
        _ => panic!("holder must be an account address"),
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
) -> (BytesN<32>, Vec<soroban_sdk::Vec<BytesN<32>>>) {
    let mut levels: soroban_sdk::Vec<soroban_sdk::Vec<BytesN<32>>> = soroban_sdk::Vec::new(env);
    let mut level = soroban_sdk::Vec::new(env);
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
        let mut next = soroban_sdk::Vec::new(env);
        let mut index = 0;
        while index < level.len() {
            if index + 1 < level.len() {
                next.push_back(node_hash(
                    env,
                    &level.get(index).unwrap(),
                    &level.get(index + 1).unwrap(),
                ));
            } else {
                next.push_back(level.get(index).unwrap());
            }
            index += 2;
        }
        level = next;
        levels.push_back(level.clone());
    }

    let mut proofs: Vec<soroban_sdk::Vec<BytesN<32>>> = Vec::new();
    for leaf_index in 0..leaves.len() as u32 {
        let mut siblings = soroban_sdk::Vec::new(env);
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
        proofs.push(siblings);
    }

    let root = levels.get(levels.len() - 1).unwrap().get(0).unwrap();
    (root, proofs)
}

proptest! {
    #[test]
    fn merkle_claims_pay_the_full_committed_total_once(
        count in 1usize..8,
        entitlements in prop::collection::vec(1i128..100, 1..8),
    ) {
        let count = count.min(entitlements.len());
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let payment_token = env.register(MockPaymentToken, ());
        let asset_token = env.register(MockPaymentToken, ());
        let dividend_id = env.register(DividendContract, ());
        let dividend = DividendContractClient::new(&env, &dividend_id);
        dividend.initialize(&admin);

        let mut leaves = Vec::new();
        for index in 0..count {
            leaves.push((account(&env, [u8::try_from(index + 1).unwrap(); 32]), entitlements[index]));
        }
        let total: i128 = entitlements[..count].iter().sum();
        let distribution_id = dividend.create_distribution(
            &admin,
            &asset_token,
            &payment_token,
            &total,
        );
        let (root, proofs) = merkle_tree(&env, distribution_id, &leaves);
        dividend.set_root(
            &admin,
            &distribution_id,
            &root,
            &u32::try_from(count).unwrap(),
            &1000,
            &total,
        );

        for index in 0..count {
            let holder = leaves[index].0.clone();
            let due = dividend.claim(
                &ClaimProof {
                    distribution_id,
                    holder: holder.clone(),
                    entitlement: leaves[index].1,
                    siblings: proofs[index].clone(),
                },
                &u32::try_from(index).unwrap(),
            );
            prop_assert_eq!(due, leaves[index].1);
            prop_assert_eq!(dividend.merkle_paid(&distribution_id, &holder), due);
            let replay = dividend.try_claim(
                &ClaimProof {
                    distribution_id,
                    holder,
                    entitlement: leaves[index].1,
                    siblings: proofs[index].clone(),
                },
                &u32::try_from(index).unwrap(),
            );
            prop_assert!(replay.is_err());
        }

        prop_assert_eq!(dividend.get_distribution(&distribution_id).distributed, total);
    }
}


#[contracttype]
#[derive(Clone)]
enum TrackedKey {
    Balance(Address),
}

#[contract]
pub struct MockTrackedToken;

#[contractimpl]
impl MockTrackedToken {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let cur: i128 = env
            .storage()
            .persistent()
            .get(&TrackedKey::Balance(to.clone()))
            .unwrap_or(0);
        env.storage()
            .persistent()
            .set(&TrackedKey::Balance(to), &(cur + amount));
    }

    pub fn balance(env: Env, holder: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&TrackedKey::Balance(holder))
            .unwrap_or(0)
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        let fb = Self::balance(env.clone(), from.clone());
        let tb = Self::balance(env.clone(), to.clone());
        assert!(amount > 0 && fb >= amount);
        env.storage()
            .persistent()
            .set(&TrackedKey::Balance(from), &(fb - amount));
        env.storage()
            .persistent()
            .set(&TrackedKey::Balance(to), &(tb + amount));
    }
}

#[contract]
pub struct AllowAllCompliance;

#[contractimpl]
impl AllowAllCompliance {
    pub fn is_allowed(_env: Env, _who: Address) -> bool {
        true
    }
}

fn multi_merkle_tree(
    env: &Env,
    distribution_id: u64,
    leaves: &[(Address, Address, i128, u32)],
) -> (BytesN<32>, Vec<soroban_sdk::Vec<BytesN<32>>>) {
    let mut levels: soroban_sdk::Vec<soroban_sdk::Vec<BytesN<32>>> = soroban_sdk::Vec::new(env);
    let mut level = soroban_sdk::Vec::new(env);
    for (index, (holder, token, gross, tax_bps)) in leaves.iter().enumerate() {
        level.push_back(multi_leaf_hash(
            env,
            distribution_id,
            u32::try_from(index).unwrap(),
            holder,
            token,
            *gross,
            *tax_bps,
        ));
    }
    levels.push_back(level.clone());

    while level.len() > 1 {
        let mut next = soroban_sdk::Vec::new(env);
        let mut i = 0u32;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push_back(merkle_node_hash(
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

    let mut proofs: Vec<soroban_sdk::Vec<BytesN<32>>> = Vec::new();
    for leaf_index in 0..u32::try_from(leaves.len()).unwrap() {
        let mut siblings = soroban_sdk::Vec::new(env);
        let mut index = leaf_index;
        for lvl in levels
            .iter()
            .take(usize::try_from(levels.len() - 1).unwrap())
        {
            let sibling = index ^ 1;
            if sibling < lvl.len() {
                siblings.push_back(lvl.get(sibling).unwrap());
            }
            index /= 2;
        }
        proofs.push(siblings);
    }

    let root = levels.get(levels.len() - 1).unwrap().get(0).unwrap();
    (root, proofs)
}

proptest! {
    /// Issue #541 acceptance: verifies exact conservation of funds across
    /// `claimed_net`, `tax_withheld`, and `escheated` buckets for arbitrary
    /// multi-currency leaf schedules, claim subsets (including estate claims),
    /// and statutory escheatment sweeps.
    #[test]
    fn multi_currency_claimed_tax_and_escheated_buckets_conserve_exact_totals(
        specs in prop::collection::vec(
            (0u8..3u8, 1i128..50_000i128, 0u32..=4_000u32, 0u8..3u8),
            1..10,
        ),
    ) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(100);

        let admin = Address::generate(&env);
        let custodian = Address::generate(&env);
        let treasury = Address::generate(&env);
        let asset_token = env.register(MockPaymentToken, ());

        let token_ids = [
            env.register(MockTrackedToken, ()),
            env.register(MockTrackedToken, ()),
            env.register(MockTrackedToken, ()),
        ];

        let compliance_id = env.register(AllowAllCompliance, ());
        let agent1 = Address::generate(&env);
        let agent2 = Address::generate(&env);

        let dividend_id = env.register(DividendContract, ());
        let dividend = DividendContractClient::new(&env, &dividend_id);
        dividend.initialize(&admin);

        let mut agents = soroban_sdk::Vec::new(&env);
        agents.push_back(agent1.clone());
        agents.push_back(agent2.clone());
        dividend.configure_transfer_agent_multisig(&admin, &compliance_id, &agents, &2);

        let mut leaves: Vec<(Address, Address, i128, u32)> = Vec::new();
        let mut expected_totals = [0i128; 3];
        for (idx, &(tok_idx, gross, tax_bps, _action)) in specs.iter().enumerate() {
            let holder = account(&env, [u8::try_from(idx + 1).unwrap(); 32]);
            let token = token_ids[usize::from(tok_idx)].clone();
            expected_totals[usize::from(tok_idx)] += gross;
            leaves.push((holder, token, gross, tax_bps));
        }

        let mut allocs = soroban_sdk::Vec::new(&env);
        for (t_idx, &total) in expected_totals.iter().enumerate() {
            if total > 0 {
                MockTrackedTokenClient::new(&env, &token_ids[t_idx]).mint(&admin, &total);
                allocs.push_back(TokenAllocation {
                    token: token_ids[t_idx].clone(),
                    total_amount: total,
                });
            }
        }

        let (root, proofs) = multi_merkle_tree(&env, 0, &leaves);
        let dist_id = dividend.create_multi_currency_distribution(
            &admin,
            &asset_token,
            &allocs,
            &root,
            &u32::try_from(leaves.len()).unwrap(),
            &400,
            &500,
            &custodian,
            &treasury,
        );

        let mut expected_net = [0i128; 3];
        let mut expected_tax = [0i128; 3];
        let mut expected_escheated = [0i128; 3];
        let mut recipients: Vec<(usize, Address)> = Vec::new();

        for (idx, &(tok_idx, gross, tax_bps, action)) in specs.iter().enumerate() {
            let t = usize::from(tok_idx);
            let proof = MultiCurrencyClaimProof {
                distribution_id: dist_id,
                holder: leaves[idx].0.clone(),
                payout_token: leaves[idx].1.clone(),
                gross_amount: gross,
                tax_bps,
                siblings: proofs[idx].clone(),
            };
            match action {
                0 => {
                    // Direct holder claim.
                    let out = dividend.claim_multi_currency(&proof, &u32::try_from(idx).unwrap());
                    prop_assert_eq!(out.net_amount + out.tax_withheld, gross);
                    expected_net[t] += out.net_amount;
                    expected_tax[t] += out.tax_withheld;
                    recipients.push((t, leaves[idx].0.clone()));
                }
                1 => {
                    // Estate claim via 2-of-2 transfer agent multisig.
                    let heir = account(&env, [u8::try_from(100 + idx).unwrap(); 32]);
                    let legal_hash = BytesN::from_array(&env, &[u8::try_from(idx + 1).unwrap(); 32]);
                    let out = dividend.claim_for_estate(
                        &leaves[idx].0,
                        &heir,
                        &legal_hash,
                        &proof,
                        &u32::try_from(idx).unwrap(),
                        &agents,
                    );
                    prop_assert_eq!(out.net_amount + out.tax_withheld, gross);
                    expected_net[t] += out.net_amount;
                    expected_tax[t] += out.tax_withheld;
                    recipients.push((t, heir));
                }
                _ => {
                    // Unclaimed -> swept to custodian upon escheatment.
                    expected_escheated[t] += gross;
                }
            }
        }

        // Advance to statutory escheatment deadline and sweep atomically.
        env.ledger().set_sequence_number(500);
        let manifest_hash = BytesN::from_array(&env, &[0xEF; 32]);
        let receipt = dividend.sweep_escheatment(&admin, &dist_id, &manifest_hash);
        prop_assert_eq!(receipt.unclaimed_manifest_hash, manifest_hash);

        // Verify exact conservation on every pool and every actual token balance.
        for pool in receipt.swept_pools.iter() {
            let t = token_ids
                .iter()
                .position(|id| *id == pool.token)
                .unwrap();
            prop_assert_eq!(pool.total_amount, expected_totals[t]);
            prop_assert_eq!(pool.claimed_net, expected_net[t]);
            prop_assert_eq!(pool.tax_withheld, expected_tax[t]);
            prop_assert_eq!(pool.escheated, expected_escheated[t]);
            prop_assert_eq!(
                pool.claimed_net + pool.tax_withheld + pool.escheated,
                pool.total_amount
            );

            let tok = MockTrackedTokenClient::new(&env, &pool.token);
            let sum_recipients: i128 = recipients
                .iter()
                .filter(|(rt, _)| *rt == t)
                .map(|(_, addr)| tok.balance(addr))
                .sum();
            prop_assert_eq!(sum_recipients, expected_net[t]);
            prop_assert_eq!(tok.balance(&treasury), expected_tax[t]);
            prop_assert_eq!(tok.balance(&custodian), expected_escheated[t]);
            prop_assert_eq!(tok.balance(&dividend_id), 0);
            prop_assert_eq!(
                sum_recipients + tok.balance(&treasury) + tok.balance(&custodian),
                expected_totals[t]
            );
        }
    }
}
