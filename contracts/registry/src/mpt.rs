use soroban_sdk::{contracttype, panic_with_error, xdr::ToXdr, Bytes, BytesN, Env, Vec};

use crate::{AssetEntry, DataKey, Error};

const DEPTH: usize = 16;
const BRANCH_BYTES: usize = 512;

/// Default minimum persistent TTL threshold (in ledgers) before keepers should bump.
pub const MIN_TTL_THRESHOLD: u32 = 17_280; // ~1 day
/// Default target persistent TTL (in ledgers) when keepers bump active branches.
pub const TARGET_TTL_EXTEND_TO: u32 = 518_400; // ~30 days

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MptProof {
    pub root: BytesN<32>,
    pub asset_id: u64,
    pub path: BytesN<8>,
    pub branches: Vec<BytesN<512>>,
    pub leaf: AssetEntry,
}

/// Internal persisted trie node: either a 16-way branch or a compacted
/// single-child extension representing an entire single-leaf subtree.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoredNode {
    Branch(BytesN<512>),
    Extension(BytesN<8>, BytesN<32>),
}

/// Non-zero child entry inside a sparse branch node for compact batch proofs.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SparseChild {
    pub nibble: u32,
    pub hash: BytesN<32>,
}

/// Deduplicated sparse representation of an internal 16-way branch node.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SparseBranchNode {
    pub children: Vec<SparseChild>,
}

/// One asset's inclusion proof referencing shared internal nodes by index.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchProofItem {
    pub asset_id: u64,
    pub path: BytesN<8>,
    pub leaf: AssetEntry,
    pub node_indices: Vec<u32>,
}

/// Deduplicated batch proof sharing common internal trie nodes across multiple
/// assets to reduce proof payload size by >50% for API/SDK batch queries.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactBatchProof {
    pub root: BytesN<32>,
    pub shared_nodes: Vec<SparseBranchNode>,
    pub items: Vec<BatchProofItem>,
}

/// Summary returned by `prune_retired_assets`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PruneReport {
    pub pruned_count: u32,
    pub nodes_removed: u32,
    pub extensions_compacted: u32,
    pub new_root: BytesN<32>,
}

/// Metadata exposed for indexers/keepers to automate ledger TTL bumps on active
/// MPT branches and prevent archival.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TtlBumpMetadata {
    pub current_ledger: u32,
    pub min_ttl_threshold: u32,
    pub target_ttl_extend_to: u32,
    pub active_node_hashes: Vec<BytesN<32>>,
    pub active_node_count: u32,
    pub last_bumped_ledger: u32,
    pub next_recommended_bump_ledger: u32,
}

pub(crate) fn zero_hash(env: &Env) -> BytesN<32> {
    BytesN::from_array(env, &[0u8; 32])
}

fn zero_branch(env: &Env) -> BytesN<512> {
    BytesN::from_array(env, &[0u8; BRANCH_BYTES])
}

pub(crate) fn root(env: &Env) -> BytesN<32> {
    env.storage()
        .instance()
        .get(&DataKey::MptRoot)
        .unwrap_or_else(|| zero_hash(env))
}

pub(crate) fn sync_root_cache(env: &Env) {
    env.storage()
        .temporary()
        .set(&DataKey::MptRootCache, &root(env));
}

pub(crate) fn cached_root(env: &Env) -> BytesN<32> {
    env.storage()
        .temporary()
        .get(&DataKey::MptRootCache)
        .unwrap_or_else(|| root(env))
}

fn key_path(env: &Env, asset_id: u64) -> BytesN<8> {
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_array(env, b"tessera-registry-path-v1"));
    preimage.append(&Bytes::from_array(env, &asset_id.to_be_bytes()));
    let digest: Bytes = env.crypto().sha256(&preimage).into();
    BytesN::from_array(
        env,
        &[
            digest.get(0).unwrap(),
            digest.get(1).unwrap(),
            digest.get(2).unwrap(),
            digest.get(3).unwrap(),
            digest.get(4).unwrap(),
            digest.get(5).unwrap(),
            digest.get(6).unwrap(),
            digest.get(7).unwrap(),
        ],
    )
}

fn nibble_at(path: &BytesN<8>, level: usize) -> usize {
    let byte = path.get((level / 2) as u32).unwrap();
    if level % 2 == 0 {
        (byte >> 4) as usize
    } else {
        (byte & 0x0f) as usize
    }
}

fn leaf_hash(env: &Env, entry: &AssetEntry) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_array(env, b"tessera-registry-leaf-v1"));
    preimage.append(&entry.clone().to_xdr(env));
    env.crypto().sha256(&preimage).into()
}

fn branch_hash(env: &Env, node: &BytesN<512>) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_array(env, b"tessera-registry-branch-v1"));
    preimage.append(&node.clone().into());
    env.crypto().sha256(&preimage).into()
}

fn read_child(env: &Env, node: &BytesN<512>, index: usize) -> BytesN<32> {
    let mut child = [0u8; 32];
    for (i, slot) in child.iter_mut().enumerate() {
        *slot = node.get((index * 32 + i) as u32).unwrap();
    }
    BytesN::from_array(env, &child)
}

fn write_child(node: &mut BytesN<512>, index: usize, child: &BytesN<32>) {
    for i in 0..32 {
        node.set((index * 32 + i) as u32, child.get(i as u32).unwrap());
    }
}

/// Canonical sparse-trie hash of a single-leaf subtree starting at `level`.
///
/// Computing this bottom-up guarantees that compacting any single-child
/// subtree into a `StoredNode::Extension` yields the exact same Merkle root
/// as an expanded 16-level sparse trie, preserving order-independent root
/// invariance across arbitrary inserts, updates, and prunes.
fn canonical_extension_hash(
    env: &Env,
    level: usize,
    path: &BytesN<8>,
    leaf: &BytesN<32>,
) -> BytesN<32> {
    let mut cur = leaf.clone();
    let mut l = DEPTH;
    while l > level {
        l -= 1;
        let mut node = zero_branch(env);
        write_child(&mut node, nibble_at(path, l), &cur);
        cur = branch_hash(env, &node);
    }
    cur
}

fn load_node(env: &Env, hash: &BytesN<32>) -> Option<StoredNode> {
    if *hash == zero_hash(env) {
        return None;
    }
    env.storage()
        .persistent()
        .get(&DataKey::MptNode(hash.clone()))
}

fn store_node(env: &Env, hash: &BytesN<32>, node: &StoredNode) {
    env.storage()
        .persistent()
        .set(&DataKey::MptNode(hash.clone()), node);
}

fn remove_node(env: &Env, hash: &BytesN<32>) -> bool {
    if *hash == zero_hash(env) {
        return false;
    }
    let key = DataKey::MptNode(hash.clone());
    if env.storage().persistent().has(&key) {
        env.storage().persistent().remove(&key);
        true
    } else {
        false
    }
}

fn store_extension(env: &Env, level: usize, path: &BytesN<8>, leaf: &BytesN<32>) -> BytesN<32> {
    let hash = canonical_extension_hash(env, level, path, leaf);
    store_node(
        env,
        &hash,
        &StoredNode::Extension(path.clone(), leaf.clone()),
    );
    hash
}

fn insert_at(
    env: &Env,
    level: usize,
    path: &BytesN<8>,
    leaf: &BytesN<32>,
    node_hash: &BytesN<32>,
) -> BytesN<32> {
    let z = zero_hash(env);
    if *node_hash == z {
        return store_extension(env, level, path, leaf);
    }

    match load_node(env, node_hash) {
        None => store_extension(env, level, path, leaf),
        Some(StoredNode::Extension(ext_path, ext_leaf)) => {
            if ext_path == *path {
                if ext_leaf == *leaf {
                    return node_hash.clone();
                }
                remove_node(env, node_hash);
                return store_extension(env, level, path, leaf);
            }
            // Split the extension into a branch at `level`.
            remove_node(env, node_hash);
            let mut node = zero_branch(env);
            let idx_old = nibble_at(&ext_path, level);
            let idx_new = nibble_at(path, level);
            if idx_old == idx_new {
                let child_hash = if level + 1 == DEPTH {
                    // Two distinct 8-byte paths cannot share all 16 nibbles.
                    leaf.clone()
                } else {
                    let seed = store_extension(env, level + 1, &ext_path, &ext_leaf);
                    insert_at(env, level + 1, path, leaf, &seed)
                };
                write_child(&mut node, idx_new, &child_hash);
            } else {
                let old_child = if level + 1 == DEPTH {
                    ext_leaf
                } else {
                    store_extension(env, level + 1, &ext_path, &ext_leaf)
                };
                let new_child = if level + 1 == DEPTH {
                    leaf.clone()
                } else {
                    store_extension(env, level + 1, path, leaf)
                };
                write_child(&mut node, idx_old, &old_child);
                write_child(&mut node, idx_new, &new_child);
            }
            let hash = branch_hash(env, &node);
            store_node(env, &hash, &StoredNode::Branch(node));
            hash
        }
        Some(StoredNode::Branch(mut node)) => {
            let index = nibble_at(path, level);
            let child_hash = read_child(env, &node, index);
            let next = if level + 1 == DEPTH {
                leaf.clone()
            } else {
                insert_at(env, level + 1, path, leaf, &child_hash)
            };
            if next == child_hash {
                return node_hash.clone();
            }
            remove_node(env, node_hash);
            write_child(&mut node, index, &next);
            let hash = branch_hash(env, &node);
            store_node(env, &hash, &StoredNode::Branch(node));
            hash
        }
    }
}

pub(crate) fn insert(env: &Env, entry: &AssetEntry) {
    let path = key_path(env, entry.id);
    let leaf = leaf_hash(env, entry);
    let next = insert_at(env, 0, &path, &leaf, &root(env));
    env.storage().instance().set(&DataKey::MptRoot, &next);
    sync_root_cache(env);
}

struct PruneStats {
    nodes_removed: u32,
    extensions_compacted: u32,
}

fn prune_at(
    env: &Env,
    level: usize,
    path: &BytesN<8>,
    node_hash: &BytesN<32>,
    stats: &mut PruneStats,
) -> BytesN<32> {
    let z = zero_hash(env);
    if *node_hash == z {
        return z;
    }

    match load_node(env, node_hash) {
        None => z,
        Some(StoredNode::Extension(ext_path, _ext_leaf)) => {
            if ext_path == *path {
                if remove_node(env, node_hash) {
                    stats.nodes_removed = stats.nodes_removed.saturating_add(1);
                }
                z
            } else {
                node_hash.clone()
            }
        }
        Some(StoredNode::Branch(mut node)) => {
            let index = nibble_at(path, level);
            let child_hash = read_child(env, &node, index);
            if child_hash == z {
                return node_hash.clone();
            }

            let next_child = if level + 1 == DEPTH {
                z.clone()
            } else {
                prune_at(env, level + 1, path, &child_hash, stats)
            };

            if next_child == child_hash {
                return node_hash.clone();
            }

            // Reclaim old branch node from persistent storage.
            if remove_node(env, node_hash) {
                stats.nodes_removed = stats.nodes_removed.saturating_add(1);
            }
            write_child(&mut node, index, &next_child);

            // Count remaining non-zero children to decide between deletion,
            // single-child extension compaction, or keeping the branch.
            let mut non_zero_count: u32 = 0;
            let mut last_idx: usize = 0;
            let mut last_child = z.clone();
            for i in 0..16 {
                let c = read_child(env, &node, i);
                if c != z {
                    non_zero_count += 1;
                    last_idx = i;
                    last_child = c;
                }
            }

            if non_zero_count == 0 {
                return z;
            }

            if non_zero_count == 1 {
                if level + 1 == DEPTH {
                    // Single leaf child at bottom level -> compact into Extension.
                    let mut single_path = path.to_array();
                    let byte_idx = level / 2;
                    if level % 2 == 0 {
                        single_path[byte_idx] =
                            (single_path[byte_idx] & 0x0f) | ((last_idx as u8) << 4);
                    } else {
                        single_path[byte_idx] =
                            (single_path[byte_idx] & 0xf0) | (last_idx as u8);
                    }
                    let ext_path = BytesN::from_array(env, &single_path);
                    let ext_hash = store_extension(env, level, &ext_path, &last_child);
                    stats.extensions_compacted = stats.extensions_compacted.saturating_add(1);
                    return ext_hash;
                }

                if let Some(StoredNode::Extension(child_path, child_leaf)) =
                    load_node(env, &last_child)
                {
                    // Compact single-child Branch + child Extension into one Extension!
                    if remove_node(env, &last_child) {
                        stats.nodes_removed = stats.nodes_removed.saturating_add(1);
                    }
                    let ext_hash = store_extension(env, level, &child_path, &child_leaf);
                    stats.extensions_compacted = stats.extensions_compacted.saturating_add(1);
                    return ext_hash;
                }
            }

            let new_hash = branch_hash(env, &node);
            store_node(env, &new_hash, &StoredNode::Branch(node));
            new_hash
        }
    }
}

/// Remove a retired asset from the MPT, reclaiming dead persistent nodes and
/// compacting single-child extension chains.
pub(crate) fn prune(env: &Env, asset_id: u64) -> (u32, u32, BytesN<32>) {
    let path = key_path(env, asset_id);
    let mut stats = PruneStats {
        nodes_removed: 0,
        extensions_compacted: 0,
    };
    let next = prune_at(env, 0, &path, &root(env), &mut stats);
    env.storage().instance().set(&DataKey::MptRoot, &next);
    sync_root_cache(env);
    (stats.nodes_removed, stats.extensions_compacted, next)
}

/// Expand a single-leaf extension from `start_level..DEPTH` into its canonical
/// 512-byte branch nodes for backwards-compatible `MptProof` construction.
fn expand_extension_branches(
    env: &Env,
    start_level: usize,
    path: &BytesN<8>,
    leaf: &BytesN<32>,
    out: &mut Vec<BytesN<512>>,
) {
    // Precompute child hashes from bottom up so we push top-down (start_level..DEPTH).
    let mut child_hashes: [Option<BytesN<32>>; DEPTH] = core::array::from_fn(|_| None);
    let mut cur = leaf.clone();
    let mut l = DEPTH;
    while l > start_level {
        l -= 1;
        child_hashes[l] = Some(cur.clone());
        let mut node = zero_branch(env);
        write_child(&mut node, nibble_at(path, l), &cur);
        cur = branch_hash(env, &node);
    }
    for level in start_level..DEPTH {
        let mut node = zero_branch(env);
        let child = child_hashes[level].as_ref().unwrap();
        write_child(&mut node, nibble_at(path, level), child);
        out.push_back(node);
    }
}

pub(crate) fn proof(env: &Env, asset_id: u64, leaf: &AssetEntry) -> MptProof {
    let path = key_path(env, asset_id);
    let current_root = root(env);
    let mut node_hash = current_root.clone();
    let mut branches = Vec::new(env);
    let mut level = 0;

    while level < DEPTH {
        match load_node(env, &node_hash) {
            Some(StoredNode::Branch(node)) => {
                branches.push_back(node.clone());
                node_hash = read_child(env, &node, nibble_at(&path, level));
                level += 1;
            }
            Some(StoredNode::Extension(ext_path, ext_leaf)) => {
                expand_extension_branches(env, level, &ext_path, &ext_leaf, &mut branches);
                break;
            }
            None => {
                branches.push_back(zero_branch(env));
                node_hash = zero_hash(env);
                level += 1;
            }
        }
    }

    MptProof {
        root: current_root,
        asset_id,
        path,
        branches,
        leaf: leaf.clone(),
    }
}

pub(crate) fn verify_against_root(env: &Env, expected_root: &BytesN<32>, proof: &MptProof) -> bool {
    if proof.root != *expected_root
        || proof.branches.len() != DEPTH as u32
        || proof.leaf.id != proof.asset_id
        || proof.path != key_path(env, proof.asset_id)
    {
        return false;
    }

    let expected_leaf = leaf_hash(env, &proof.leaf);
    let mut expected = proof.root.clone();
    for (level, node) in proof.branches.iter().enumerate() {
        if branch_hash(env, &node) != expected {
            return false;
        }
        expected = read_child(env, &node, nibble_at(&proof.path, level));
    }
    expected == expected_leaf
}

pub(crate) fn verify(env: &Env, proof: &MptProof) -> bool {
    verify_against_root(env, &root(env), proof)
}

pub(crate) fn assert_valid_proof(env: &Env, proof: &MptProof) {
    if !verify(env, proof) {
        panic_with_error!(env, Error::InvalidMptProof);
    }
}

/// Compress a dense `BytesN<512>` branch node into a sparse list of non-zero children.
fn to_sparse_branch(env: &Env, node: &BytesN<512>) -> SparseBranchNode {
    let z = zero_hash(env);
    let mut children = Vec::new(env);
    for nibble in 0..16 {
        let child = read_child(env, node, nibble);
        if child != z {
            children.push_back(SparseChild {
                nibble: nibble as u32,
                hash: child,
            });
        }
    }
    SparseBranchNode { children }
}

/// Reconstruct a dense `BytesN<512>` branch node from a `SparseBranchNode`.
fn from_sparse_branch(env: &Env, sparse: &SparseBranchNode) -> Option<BytesN<512>> {
    let mut node = zero_branch(env);
    let mut seen_mask: u16 = 0;
    for child in sparse.children.iter() {
        if child.nibble >= 16 {
            return None;
        }
        let bit = 1u16 << child.nibble;
        if seen_mask & bit != 0 {
            return None;
        }
        seen_mask |= bit;
        write_child(&mut node, child.nibble as usize, &child.hash);
    }
    Some(node)
}

/// Build a deduplicated `CompactBatchProof` from a set of individual `MptProof`s,
/// sharing common internal trie nodes and omitting empty child slots.
pub(crate) fn compress_batch(env: &Env, proofs: &Vec<MptProof>) -> CompactBatchProof {
    let batch_root = if let Some(first) = proofs.get(0) {
        first.root
    } else {
        root(env)
    };
    let mut shared_nodes: Vec<SparseBranchNode> = Vec::new(env);
    let mut shared_hashes: Vec<BytesN<32>> = Vec::new(env);
    let mut items: Vec<BatchProofItem> = Vec::new(env);

    for p in proofs.iter() {
        let mut node_indices = Vec::new(env);
        for branch in p.branches.iter() {
            let h = branch_hash(env, &branch);
            let mut found: Option<u32> = None;
            for i in 0..shared_hashes.len() {
                if shared_hashes.get(i).unwrap() == h {
                    found = Some(i);
                    break;
                }
            }
            let idx = match found {
                Some(i) => i,
                None => {
                    let i = shared_nodes.len();
                    shared_nodes.push_back(to_sparse_branch(env, &branch));
                    shared_hashes.push_back(h);
                    i
                }
            };
            node_indices.push_back(idx);
        }
        items.push_back(BatchProofItem {
            asset_id: p.asset_id,
            path: p.path,
            leaf: p.leaf,
            node_indices,
        });
    }

    CompactBatchProof {
        root: batch_root,
        shared_nodes,
        items,
    }
}

/// Verify a batch of `MptProof`s against `expected_root` by deduplicating shared
/// internal trie nodes and verifying every inclusion path against `expected_root`.
pub(crate) fn verify_batch(
    env: &Env,
    expected_root: &BytesN<32>,
    proofs: &Vec<MptProof>,
) -> bool {
    if proofs.is_empty() {
        return false;
    }
    for p in proofs.iter() {
        if p.root != *expected_root {
            return false;
        }
    }
    let compact = compress_batch(env, proofs);
    verify_compact_batch(env, expected_root, &compact)
}

/// Verify a `CompactBatchProof` against `expected_root`, hashing each shared
/// internal node at most once.
pub(crate) fn verify_compact_batch(
    env: &Env,
    expected_root: &BytesN<32>,
    batch: &CompactBatchProof,
) -> bool {
    if batch.root != *expected_root || batch.items.is_empty() {
        return false;
    }

    // Reconstruct and hash each unique shared internal node once.
    let mut node_hashes: Vec<BytesN<32>> = Vec::new(env);
    let mut dense_nodes: Vec<BytesN<512>> = Vec::new(env);
    for sparse in batch.shared_nodes.iter() {
        let Some(dense) = from_sparse_branch(env, &sparse) else {
            return false;
        };
        node_hashes.push_back(branch_hash(env, &dense));
        dense_nodes.push_back(dense);
    }

    for item in batch.items.iter() {
        if item.node_indices.len() != DEPTH as u32
            || item.leaf.id != item.asset_id
            || item.path != key_path(env, item.asset_id)
        {
            return false;
        }
        let expected_leaf = leaf_hash(env, &item.leaf);
        let mut expected = batch.root.clone();
        for (level, idx) in item.node_indices.iter().enumerate() {
            if idx >= node_hashes.len() {
                return false;
            }
            if node_hashes.get(idx).unwrap() != expected {
                return false;
            }
            let dense = dense_nodes.get(idx).unwrap();
            expected = read_child(env, &dense, nibble_at(&item.path, level));
        }
        if expected != expected_leaf {
            return false;
        }
    }
    true
}

fn collect_nodes_rec(env: &Env, level: usize, hash: &BytesN<32>, out: &mut Vec<BytesN<32>>) {
    let z = zero_hash(env);
    if *hash == z {
        return;
    }
    let Some(node) = load_node(env, hash) else {
        return;
    };
    out.push_back(hash.clone());
    if let StoredNode::Branch(branch) = node {
        if level + 1 < DEPTH {
            for i in 0..16 {
                let child = read_child(env, &branch, i);
                if child != z {
                    collect_nodes_rec(env, level + 1, &child, out);
                }
            }
        }
    }
}

/// Collect all currently live persistent MPT node hashes reachable from the root.
pub(crate) fn collect_active_nodes(env: &Env) -> Vec<BytesN<32>> {
    let mut out = Vec::new(env);
    let r = root(env);
    collect_nodes_rec(env, 0, &r, &mut out);
    out
}

/// Build TTL bump automation metadata for indexers and keepers.
pub(crate) fn ttl_bump_metadata(env: &Env) -> TtlBumpMetadata {
    let current_ledger = env.ledger().sequence();
    let last_bumped_ledger: u32 = env
        .storage()
        .instance()
        .get(&DataKey::LastTtlBumpLedger)
        .unwrap_or(0);
    let active_node_hashes = collect_active_nodes(env);
    let active_node_count = active_node_hashes.len();
    let next_recommended_bump_ledger = if last_bumped_ledger == 0 {
        current_ledger
    } else {
        last_bumped_ledger.saturating_add(TARGET_TTL_EXTEND_TO.saturating_sub(MIN_TTL_THRESHOLD))
    };
    TtlBumpMetadata {
        current_ledger,
        min_ttl_threshold: MIN_TTL_THRESHOLD,
        target_ttl_extend_to: TARGET_TTL_EXTEND_TO,
        active_node_hashes,
        active_node_count,
        last_bumped_ledger,
        next_recommended_bump_ledger,
    }
}

/// Permissionlessly bump persistent TTL for active trie nodes to prevent archival.
pub(crate) fn bump_active_ttls(env: &Env, node_hashes: &Vec<BytesN<32>>) -> u32 {
    let mut bumped: u32 = 0;
    for h in node_hashes.iter() {
        let key = DataKey::MptNode(h);
        if env.storage().persistent().has(&key) {
            env.storage()
                .persistent()
                .extend_ttl(&key, MIN_TTL_THRESHOLD, TARGET_TTL_EXTEND_TO);
            bumped = bumped.saturating_add(1);
        }
    }
    env.storage()
        .instance()
        .extend_ttl(MIN_TTL_THRESHOLD, TARGET_TTL_EXTEND_TO);
    env.storage()
        .instance()
        .set(&DataKey::LastTtlBumpLedger, &env.ledger().sequence());
    bumped
}
