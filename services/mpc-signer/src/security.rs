//! Authenticated peer envelopes and encrypted-at-rest share storage.
use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub fn authenticate_peer(secret: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(payload);
    mac.finalize().into_bytes().into()
}

pub fn verify_peer(secret: &[u8], payload: &[u8], tag: &[u8; 32]) -> bool {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(payload);
    mac.verify_slice(tag).is_ok()
}

pub fn seal_share(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    ChaCha20Poly1305::new(key.into()).encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| "share encryption failed".to_owned())
}

pub fn open_share(key: &[u8; 32], nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    ChaCha20Poly1305::new(key.into()).decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| "share authentication failed".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_encryption_round_trips_and_rejects_tampering() {
        let key = [7u8; 32]; let nonce = [9u8; 12];
        let sealed = seal_share(&key, &nonce, b"secret").unwrap();
        assert_eq!(open_share(&key, &nonce, &sealed).unwrap(), b"secret");
        assert!(open_share(&[8u8; 32], &nonce, &sealed).is_err());
    }
}
