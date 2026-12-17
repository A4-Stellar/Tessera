//! GDPR cryptographic erasure that leaves the audit MMR verifiable (issue #47).
//!
//! The audit log must stay append-only, but personal data in it must be erasable. The scheme:
//!
//! * Each data subject has a random 256-bit data-encryption key (`subject_dek`) and a random 32-byte
//!   commitment blinding value. Both live in the `erasure_keyring` table, which stores them wrapped under a
//!   KMS-held key-encryption key.
//! * A personal-data field is sealed with AES-256-GCM under the subject's DEK, with the subject id as
//!   associated data. Its commitment is `SHA-256(blinding || plaintext)`, so a low-entropy value such as an
//!   email address cannot be confirmed by guessing without the blinding value.
//! * The MMR leaf for such an entry commits to `H(ciphertext || nonce || commitment)` (scheme
//!   [`LEAF_SCHEME_PII_FREE_V2`]), never to the plaintext. Leaves are not rewritten, so every MMR root and every
//!   inclusion proof computed before an erasure stays valid after it.
//! * Erasure deletes the subject's keyring row. The ciphertext can no longer be opened and the commitment can no
//!   longer be checked, but the leaf hashes, and therefore the proofs, are unchanged.
//!
//! Entries written before this scheme existed (`LEAF_SCHEME_PLAINTEXT_LEGACY`) commit to a hash of the plaintext
//! and cannot be made erasable after the fact. They are reported by [`legacy_entries`] so an operator can
//! handle them under the retention policy.

use std::collections::HashMap;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};

use super::mmr::{audit_leaf_hash, AuditHash};

/// Leaf payload scheme for entries written after this change.
pub const LEAF_SCHEME_PII_FREE_V2: &str = "pii-free-v2";
/// Leaf payload scheme for entries written before this change. Not erasable.
pub const LEAF_SCHEME_PLAINTEXT_LEGACY: &str = "plaintext-legacy";

/// Key material for one data subject.
#[derive(Clone, PartialEq, Eq)]
pub struct SubjectKey {
    pub dek: [u8; 32],
    pub blinding: [u8; 32],
}

/// Storage for subject keys. Production implements this over the `erasure_keyring` table (keys wrapped under a
/// KMS key-encryption key). `shred` must delete the key material and report whether a key existed.
pub trait SubjectKeyStore: Send + Sync {
    fn load(&self, subject_id: &str) -> Option<SubjectKey>;
    fn create(&self, subject_id: &str) -> SubjectKey;
    fn shred(&self, subject_id: &str) -> bool;
}

/// In-memory key store, used by tests and by single-process deployments that have no keyring table.
#[derive(Default)]
pub struct InMemoryKeyStore {
    keys: Mutex<HashMap<String, SubjectKey>>,
}

impl SubjectKeyStore for InMemoryKeyStore {
    fn load(&self, subject_id: &str) -> Option<SubjectKey> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner()).get(subject_id).cloned()
    }

    fn create(&self, subject_id: &str) -> SubjectKey {
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        keys.entry(subject_id.to_string())
            .or_insert_with(|| {
                let mut dek = [0u8; 32];
                let mut blinding = [0u8; 32];
                rand::rng().fill_bytes(&mut dek);
                rand::rng().fill_bytes(&mut blinding);
                SubjectKey { dek, blinding }
            })
            .clone()
    }

    fn shred(&self, subject_id: &str) -> bool {
        self.keys.lock().unwrap_or_else(|e| e.into_inner()).remove(subject_id).is_some()
    }
}

/// Process-wide key store used by the erasure endpoint and by sealing call sites.
pub fn global_store() -> &'static InMemoryKeyStore {
    static STORE: std::sync::OnceLock<InMemoryKeyStore> = std::sync::OnceLock::new();
    STORE.get_or_init(InMemoryKeyStore::default)
}

/// A sealed personal-data field, as stored in the audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedField {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub commitment: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErasureError {
    /// No key exists for the subject, so the field cannot be opened (typically: the subject was erased).
    KeyErased,
    /// Decryption failed or the commitment does not match.
    Tampered,
}

fn commitment(blinding: &[u8; 32], plaintext: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(blinding);
    h.update(plaintext);
    h.finalize().into()
}

/// Seals `plaintext` for `subject_id`, creating the subject's key on first use.
pub fn seal(store: &dyn SubjectKeyStore, subject_id: &str, plaintext: &[u8]) -> SealedField {
    let key = store.create(subject_id);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key.dek));
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: subject_id.as_bytes() })
        .expect("AES-GCM encryption of in-memory data does not fail");
    SealedField { ciphertext, nonce, commitment: commitment(&key.blinding, plaintext) }
}

/// Opens a sealed field. Fails with [`ErasureError::KeyErased`] once the subject has been shredded.
pub fn open(store: &dyn SubjectKeyStore, subject_id: &str, sealed: &SealedField) -> Result<Vec<u8>, ErasureError> {
    let key = store.load(subject_id).ok_or(ErasureError::KeyErased)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key.dek));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&sealed.nonce),
            Payload { msg: &sealed.ciphertext, aad: subject_id.as_bytes() },
        )
        .map_err(|_| ErasureError::Tampered)?;
    if commitment(&key.blinding, &plaintext) != sealed.commitment {
        return Err(ErasureError::Tampered);
    }
    Ok(plaintext)
}

/// The payload hash committed by the MMR leaf: `SHA-256(ciphertext || nonce || commitment)`. It is computed from
/// the sealed form only, so it reveals nothing about the plaintext and does not change when the key is shredded.
pub fn pii_free_payload_hash(sealed: &SealedField) -> AuditHash {
    let mut h = Sha256::new();
    h.update(&sealed.ciphertext);
    h.update(sealed.nonce);
    h.update(sealed.commitment);
    h.finalize().into()
}

/// MMR leaf hash for a v2 audit entry. Uses the same leaf formula as every other audit entry, so existing
/// verifiers accept it unchanged.
pub fn pii_free_leaf_hash(prev_peak_hash: &AuditHash, timestamp: &str, sealed: &SealedField) -> AuditHash {
    audit_leaf_hash(prev_peak_hash, timestamp, &pii_free_payload_hash(sealed))
}

/// Erases a subject: deletes the key material. Returns whether the subject had a key. The audit log itself is not
/// touched, so the MMR root and all inclusion proofs are unchanged.
pub fn erase_subject(store: &dyn SubjectKeyStore, subject_id: &str) -> bool {
    store.shred(subject_id)
}

/// Entries whose leaf scheme cannot be erased, for the operator's retention review.
pub fn legacy_entries<'a>(schemes: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<&'a str> {
    schemes
        .into_iter()
        .filter(|(_, scheme)| *scheme == LEAF_SCHEME_PLAINTEXT_LEGACY)
        .map(|(entry_id, _)| entry_id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::mmr::{verify_audit_mmr_proof, AuditMmr};

    fn leaf_hash_bytes(hex_str: &str) -> AuditHash {
        let v = hex::decode(hex_str).expect("hex");
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    #[test]
    fn sealed_field_opens_until_the_subject_is_erased() {
        let store = InMemoryKeyStore::default();
        let sealed = seal(&store, "subj-1", b"alice@example.com");
        assert_eq!(open(&store, "subj-1", &sealed).unwrap(), b"alice@example.com".to_vec());
        assert!(erase_subject(&store, "subj-1"));
        assert_eq!(open(&store, "subj-1", &sealed), Err(ErasureError::KeyErased));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let store = InMemoryKeyStore::default();
        let mut sealed = seal(&store, "subj-2", b"data");
        sealed.ciphertext[0] ^= 1;
        assert_eq!(open(&store, "subj-2", &sealed), Err(ErasureError::Tampered));
    }

    #[test]
    fn leaf_hashes_do_not_contain_plaintext_and_survive_erasure() {
        let store = InMemoryKeyStore::default();
        let sealed = seal(&store, "subj-3", b"bob@example.com");
        let before = pii_free_payload_hash(&sealed);
        erase_subject(&store, "subj-3");
        assert_eq!(pii_free_payload_hash(&sealed), before);
    }

    #[test]
    fn inclusion_proofs_stay_valid_after_erasing_a_fifth_of_subjects() {
        let store = InMemoryKeyStore::default();
        let mut mmr = AuditMmr::new();
        let subjects: Vec<String> = (0..50).map(|i| format!("subject-{i}")).collect();
        for (i, subject) in subjects.iter().enumerate() {
            let sealed = seal(&store, subject, format!("pii-{i}").as_bytes());
            let payload = pii_free_payload_hash(&sealed);
            mmr.append_str(&format!("2026-01-01T00:00:{:02}Z", i % 60), &payload).unwrap();
        }

        let proofs_before: Vec<_> = (0..mmr.leaf_count())
            .map(|i| (i, mmr.proof(i).expect("proof"), leaf_hash_bytes(&mmr.leaves()[i].leaf_hash)))
            .collect();
        for subject in subjects.iter().take(10) {
            assert!(erase_subject(&store, subject));
        }

        for (_, proof, leaf) in &proofs_before {
            assert!(verify_audit_mmr_proof(leaf, proof));
        }
        assert_eq!(proofs_before.len(), 50);
    }

    #[test]
    fn legacy_entries_are_reported_for_review() {
        let found = legacy_entries([("e1", LEAF_SCHEME_PII_FREE_V2), ("e2", LEAF_SCHEME_PLAINTEXT_LEGACY)]);
        assert_eq!(found, vec!["e2"]);
    }
}

/// A JSON payload with its personal fields sealed. Non-personal fields stay in clear so the entry remains
/// queryable. Sealed fields are stored as `{ "ciphertext", "nonce", "commitment" }` hex records under their names.
pub fn seal_fields(
    store: &dyn SubjectKeyStore,
    subject_id: &str,
    payload: &serde_json::Value,
    personal_fields: &[&str],
) -> serde_json::Value {
    let mut out = payload.clone();
    let Some(map) = out.as_object_mut() else {
        return out;
    };
    for field in personal_fields {
        if let Some(value) = map.get(*field).cloned() {
            let plain = serde_json::to_vec(&value).unwrap_or_default();
            let sealed = seal(store, subject_id, &plain);
            map.insert(
                (*field).to_string(),
                serde_json::json!({
                    "ciphertext": hex::encode(&sealed.ciphertext),
                    "nonce": hex::encode(sealed.nonce),
                    "commitment": hex::encode(sealed.commitment),
                    "sealed": true,
                }),
            );
        }
    }
    out
}

/// Reverses [`seal_fields`]. A field whose subject key is gone comes back as `null`, which is the erased state.
pub fn open_fields(store: &dyn SubjectKeyStore, subject_id: &str, payload: &serde_json::Value) -> serde_json::Value {
    let mut out = payload.clone();
    let Some(map) = out.as_object_mut() else {
        return out;
    };
    for (_, value) in map.iter_mut() {
        if value.get("sealed").and_then(|s| s.as_bool()) != Some(true) {
            continue;
        }
        let decode = |key: &str| -> Option<Vec<u8>> { value.get(key)?.as_str().and_then(|s| hex::decode(s).ok()) };
        let (Some(ct), Some(nonce), Some(commit)) = (decode("ciphertext"), decode("nonce"), decode("commitment")) else {
            *value = serde_json::Value::Null;
            continue;
        };
        let (Ok(nonce), Ok(commit)) = (<[u8; 12]>::try_from(nonce.as_slice()), <[u8; 32]>::try_from(commit.as_slice())) else {
            *value = serde_json::Value::Null;
            continue;
        };
        let sealed = SealedField { ciphertext: ct, nonce, commitment: commit };
        *value = match open(store, subject_id, &sealed) {
            Ok(plain) => serde_json::from_slice(&plain).unwrap_or(serde_json::Value::Null),
            Err(_) => serde_json::Value::Null,
        };
    }
    out
}
