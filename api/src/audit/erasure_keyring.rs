//! Postgres-backed subject keyring for GDPR erasure (issue #47). Each subject's DEK and blinding value are stored
//! wrapped under a key-encryption key (KEK) that comes from `ERASURE_KEK` (64 hex characters). The KEK must be
//! supplied by KMS in production; the environment variable is the injection point for that.
//!
//! Wrapping: AES-256-GCM with a fresh 12-byte nonce per value, stored as `nonce || ciphertext`.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::RngCore;
use sqlx::PgPool;

use super::erasure::SubjectKey;

pub const KEK_ENV: &str = "ERASURE_KEK";
const KEK_VERSION: i32 = 1;

#[derive(Debug)]
pub enum KeyringError {
    KekMissing,
    KekInvalid,
    Wrap,
    Db(sqlx::Error),
}

impl From<sqlx::Error> for KeyringError {
    fn from(e: sqlx::Error) -> Self {
        KeyringError::Db(e)
    }
}

/// Reads the KEK from the environment.
pub fn kek_from_env() -> Result<[u8; 32], KeyringError> {
    let raw = std::env::var(KEK_ENV).map_err(|_| KeyringError::KekMissing)?;
    let bytes = hex::decode(raw.trim()).map_err(|_| KeyringError::KekInvalid)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| KeyringError::KekInvalid)
}

fn wrap(kek: &[u8; 32], plain: &[u8; 32]) -> Result<Vec<u8>, KeyringError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(kek));
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), plain.as_slice()).map_err(|_| KeyringError::Wrap)?;
    let mut out = nonce.to_vec();
    out.extend(ciphertext);
    Ok(out)
}

fn unwrap_value(kek: &[u8; 32], wrapped: &[u8]) -> Result<[u8; 32], KeyringError> {
    if wrapped.len() < 12 {
        return Err(KeyringError::Wrap);
    }
    let (nonce, ciphertext) = wrapped.split_at(12);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(kek));
    let plain = cipher.decrypt(Nonce::from_slice(nonce), ciphertext).map_err(|_| KeyringError::Wrap)?;
    <[u8; 32]>::try_from(plain.as_slice()).map_err(|_| KeyringError::Wrap)
}

/// Loads the subject's key, creating it on first use.
pub async fn load_or_create(pool: &PgPool, kek: &[u8; 32], subject_id: &str) -> Result<SubjectKey, KeyringError> {
    let row: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT wrapped_dek, wrapped_blind FROM erasure_keyring WHERE subject_id = $1")
            .bind(subject_id)
            .fetch_optional(pool)
            .await?;
    if let Some((dek, blind)) = row {
        return Ok(SubjectKey { dek: unwrap_value(kek, &dek)?, blinding: unwrap_value(kek, &blind)? });
    }

    let mut dek = [0u8; 32];
    let mut blinding = [0u8; 32];
    rand::rng().fill_bytes(&mut dek);
    rand::rng().fill_bytes(&mut blinding);
    sqlx::query(
        "INSERT INTO erasure_keyring (subject_id, wrapped_dek, wrapped_blind, kek_version) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (subject_id) DO NOTHING",
    )
    .bind(subject_id)
    .bind(wrap(kek, &dek)?)
    .bind(wrap(kek, &blinding)?)
    .bind(KEK_VERSION)
    .execute(pool)
    .await?;
    // Re-read: a concurrent creator may have won the insert, and its key is the one that stays.
    load_existing(pool, kek, subject_id).await
}

async fn load_existing(pool: &PgPool, kek: &[u8; 32], subject_id: &str) -> Result<SubjectKey, KeyringError> {
    let (dek, blind): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT wrapped_dek, wrapped_blind FROM erasure_keyring WHERE subject_id = $1")
            .bind(subject_id)
            .fetch_one(pool)
            .await?;
    Ok(SubjectKey { dek: unwrap_value(kek, &dek)?, blinding: unwrap_value(kek, &blind)? })
}

/// Deletes the subject's row. Returns whether a row existed.
pub async fn shred(pool: &PgPool, subject_id: &str) -> Result<bool, KeyringError> {
    let result = sqlx::query("DELETE FROM erasure_keyring WHERE subject_id = $1").bind(subject_id).execute(pool).await?;
    Ok(result.rows_affected() > 0)
}
