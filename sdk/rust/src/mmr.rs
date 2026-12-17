use sha2::{Digest, Sha256};

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn mmr_leaf_hash(ledger_sequence: u64, ledger_hash: &[u8; 32], state_root: &[u8; 32]) -> [u8; 32] {
    let seq = ledger_sequence.to_be_bytes();
    sha256(&[&[0x00], &seq, ledger_hash, state_root])
}

pub fn verify_leaf(leaf: &[u8; 32], leaf_index: u64, path: &[[u8; 32]], trusted_root: &[u8; 32]) -> bool {
    let mut current = *leaf;
    let mut index = leaf_index;
    for sibling in path {
        current = if index & 1 == 0 {
            sha256(&[&[0x01], &current, sibling])
        } else {
            sha256(&[&[0x01], sibling, &current])
        };
        index >>= 1;
    }
    current == *trusted_root
}
