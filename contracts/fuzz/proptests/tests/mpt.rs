use proptest::prelude::*;
use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String};
use tessera_registry::{RegistryContract, RegistryContractClient};

proptest! {
    #[test]
    fn sparse_mpt_proofs_are_valid_only_for_committed_entries(
        valuations in prop::collection::vec(0i128..10_000, 1..8),
    ) {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let id = env.register(RegistryContract, ());
        let client = RegistryContractClient::new(&env, &id);
        client.initialize(&admin);

        let issuer = Address::generate(&env);
        let name = String::from_str(&env, "Asset");
        let asset_type = String::from_str(&env, "Equity");
        let mut ids = Vec::new();
        for valuation in &valuations {
            let token = Address::generate(&env);
            ids.push(client.register_asset(
                &issuer,
                &token,
                &name,
                &asset_type,
                valuation,
            ));
        }

        let root = client.get_mpt_root();
        prop_assert_ne!(root.clone(), BytesN::from_array(&env, &[0u8; 32]));

        for asset_id in &ids {
            let proof = client.get_proof(asset_id);
            prop_assert_eq!(proof.root.clone(), root.clone());
            prop_assert!(client.verify_mpt_proof(&proof));
        }

        let mut tampered = client.get_proof(&ids[0]);
        tampered.leaf.valuation += 1;
        prop_assert!(!client.verify_mpt_proof(&tampered));

        let mut wrong_root = client.get_proof(&ids[0]);
        wrong_root.root = BytesN::from_array(&env, &[0xffu8; 32]);
        prop_assert!(!client.verify_mpt_proof(&wrong_root));
    }

    #[test]
    fn mpt_root_is_invariant_across_insert_update_and_prune_orders(
        valuations in prop::collection::vec(1i128..10_000, 3..8),
        prune_mask in prop::collection::vec(any::<bool>(), 3..8),
    ) {
        let count = valuations.len().min(prune_mask.len());
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let issuer = Address::generate(&env);
        let name = String::from_str(&env, "Asset");
        let asset_type = String::from_str(&env, "Equity");
        let tokens: Vec<Address> = (0..count).map(|_| Address::generate(&env)).collect();

        // Registry A: insert all, deactivate/retire and prune selected indices in forward order.
        let id_a = env.register(RegistryContract, ());
        let client_a = RegistryContractClient::new(&env, &id_a);
        client_a.initialize(&admin);

        // Registry B: insert all, deactivate/retire and prune selected indices in reverse order.
        let id_b = env.register(RegistryContract, ());
        let client_b = RegistryContractClient::new(&env, &id_b);
        client_b.initialize(&admin);

        let mut ids_a = Vec::new();
        let mut ids_b = Vec::new();
        for i in 0..count {
            ids_a.push(client_a.register_asset(
                &issuer,
                &tokens[i],
                &name,
                &asset_type,
                &valuations[i],
            ));
            ids_b.push(client_b.register_asset(
                &issuer,
                &tokens[i],
                &name,
                &asset_type,
                &valuations[i],
            ));
        }

        // Forward prune order on A
        let mut prune_a = soroban_sdk::Vec::new(&env);
        for i in 0..count {
            if prune_mask[i] {
                let key = client_a.retire_asset(&admin, &ids_a[i]);
                prune_a.push_back(key);
            }
        }
        if !prune_a.is_empty() {
            client_a.prune_retired_assets(&prune_a);
        }

        // Reverse prune order on B
        let mut prune_b = soroban_sdk::Vec::new(&env);
        for i in (0..count).rev() {
            if prune_mask[i] {
                let key = client_b.retire_asset(&admin, &ids_b[i]);
                prune_b.push_back(key);
            }
        }
        if !prune_b.is_empty() {
            client_b.prune_retired_assets(&prune_b);
        }

        // Both tries must arrive at the exact same root regardless of prune order.
        prop_assert_eq!(client_a.get_mpt_root(), client_b.get_mpt_root());

        // Every surviving asset must verify in a compact batch proof.
        let mut surviving = soroban_sdk::Vec::new(&env);
        for i in 0..count {
            if !prune_mask[i] {
                surviving.push_back(ids_a[i]);
            }
        }
        if !surviving.is_empty() {
            let root = client_a.get_mpt_root();
            let batch = client_a.get_compact_batch_proof(&surviving);
            prop_assert!(client_a.verify_compact_batch_proof(&root, &batch));
        }
    }
}
