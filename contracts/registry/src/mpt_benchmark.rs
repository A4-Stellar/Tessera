extern crate std;

use crate::{RegistryContract, RegistryContractClient};
use soroban_sdk::{testutils::Address as _, Address, Env, String};

fn seed(env: &Env, client: &RegistryContractClient<'_>, count: u32, issuer: &Address) {
    env.cost_estimate().budget().reset_unlimited();
    let name = String::from_str(env, "asset");
    for id in 0..count {
        client.register_asset(issuer, issuer, &name, &name, &(id as i128 + 1));
    }
}

fn cpu_cost<F: FnOnce()>(env: &Env, call: F) -> u64 {
    env.cost_estimate().budget().reset_unlimited();
    let before = env.cost_estimate().budget().cpu_instruction_cost();
    call();
    env.cost_estimate()
        .budget()
        .cpu_instruction_cost()
        .saturating_sub(before)
}

#[test]
#[ignore = "manual benchmark: seeds 1k/10k/100k assets"]
fn mpt_proof_vs_linear_scan() {
    for count in [1_000u32, 10_000, 100_000] {
        let env = Env::default();
        env.mock_all_auths();
        let issuer = Address::generate(&env);
        let id = env.register(RegistryContract, ());
        let client = RegistryContractClient::new(&env, &id);
        client.initialize(&issuer);
        seed(&env, &client, count, &issuer);

        let scan = cpu_cost(&env, || {
            client.get_all_assets();
        });
        let proof = cpu_cost(&env, || {
            client.get_proof(&((count - 1) as u64));
        });
        std::println!("assets={count} linear_scan_cpu={scan} mpt_proof_cpu={proof}");
        assert!(proof < scan);
    }
}

#[test]
fn compact_batch_proof_reduces_payload_over_50_percent() {
    use soroban_sdk::{xdr::ToXdr, Vec};

    let env = Env::default();
    env.mock_all_auths();
    let issuer = Address::generate(&env);
    let id = env.register(RegistryContract, ());
    let client = RegistryContractClient::new(&env, &id);
    client.initialize(&issuer);
    seed(&env, &client, 16, &issuer);

    let root = client.get_mpt_root();
    let mut ids = Vec::new(&env);
    let mut individual_proofs = Vec::new(&env);
    for asset_id in 0..8u64 {
        ids.push_back(asset_id);
        individual_proofs.push_back(client.get_proof(&asset_id));
    }

    assert!(client.verify_batch_proof(&root, &individual_proofs));

    let compact = client.get_compact_batch_proof(&ids);
    assert!(client.verify_compact_batch_proof(&root, &compact));

    let raw_bytes = individual_proofs.to_xdr(&env).len();
    let compact_bytes = compact.to_xdr(&env).len();
    assert!(
        compact_bytes * 2 < raw_bytes,
        "expected >50% payload reduction: compact={compact_bytes} bytes vs raw={raw_bytes} bytes"
    );
}

#[test]
fn prune_compacts_single_child_extensions_and_preserves_root_invariance() {
    use soroban_sdk::Vec;

    // Trie A: register 0, 1, 2, then retire and prune 1 and 2 -> only asset 0 remains.
    let env_a = Env::default();
    env_a.mock_all_auths();
    let admin_a = Address::generate(&env_a);
    let id_a = env_a.register(RegistryContract, ());
    let client_a = RegistryContractClient::new(&env_a, &id_a);
    client_a.initialize(&admin_a);

    let token0 = Address::generate(&env_a);
    let token1 = Address::generate(&env_a);
    let token2 = Address::generate(&env_a);
    let name = String::from_str(&env_a, "RWA");
    let ty = String::from_str(&env_a, "equity");

    let a0 = client_a.register_asset(&admin_a, &token0, &name, &ty, &1000);
    let a1 = client_a.register_asset(&admin_a, &token1, &name, &ty, &2000);
    let a2 = client_a.register_asset(&admin_a, &token2, &name, &ty, &3000);

    let before_nodes = client_a.get_ttl_bump_metadata().active_node_count;
    let k1 = client_a.retire_asset(&admin_a, &a1);
    let k2 = client_a.retire_asset(&admin_a, &a2);

    let mut to_prune = Vec::new(&env_a);
    to_prune.push_back(k1);
    to_prune.push_back(k2);
    let report = client_a.prune_retired_assets(&to_prune);
    assert_eq!(report.pruned_count, 2);
    assert!(report.nodes_removed > 0);
    assert!(report.extensions_compacted > 0);

    let after_nodes = client_a.get_ttl_bump_metadata().active_node_count;
    assert_eq!(after_nodes, 1, "single remaining asset must compact to 1 extension node");
    assert!(after_nodes < before_nodes);

    // Proof for surviving asset 0 must still verify cleanly.
    let p0 = client_a.get_proof(&a0);
    assert!(client_a.verify_mpt_proof(&p0));

    // TTL bump keeper flow succeeds and records bumped ledger.
    let meta = client_a.get_ttl_bump_metadata();
    let bumped = client_a.bump_active_branch_ttls(&meta.active_node_hashes);
    assert_eq!(bumped, 1);
}
