//! Verification for Tessera webhook deliveries.
//!
//! Each delivery carries `X-Tessera-Signature: sha256=<hex>`, an HMAC-SHA256 of
//! the raw body, plus `X-Tessera-Event-Type` and `X-Tessera-Delivery-ID`.
//! [`verify_delivery`] checks the signature in constant time against every active
//! secret, so a key can be rotated without dropping deliveries, and then hands
//! the delivery ID to a [`DeliveryDeduper`] so a redelivery is processed once.

use sha2::{Digest, Sha256};

/// Header carrying the `sha256=<hex>` signature.
pub const HEADER_SIGNATURE: &str = "X-Tessera-Signature";
/// Header carrying the event type.
pub const HEADER_EVENT_TYPE: &str = "X-Tessera-Event-Type";
/// Header carrying the delivery ID used for idempotency.
pub const HEADER_DELIVERY_ID: &str = "X-Tessera-Delivery-ID";

const SIGNATURE_PREFIX: &str = "sha256=";
const SHA256_BLOCK_LEN: usize = 64;

/// Why a delivery was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebhookError {
    /// No signing secret was supplied.
    #[error("no webhook signing secret configured")]
    NoSecrets,
    /// The signature header is missing or matches no secret.
    #[error("invalid webhook signature")]
    InvalidSignature,
    /// A required header is absent.
    #[error("missing required webhook header: {0}")]
    MissingHeader(&'static str),
    /// This delivery ID was already processed. Answer the sender with success.
    #[error("duplicate webhook delivery")]
    DuplicateDelivery,
}

/// Remembers delivery IDs so a redelivered event is processed once.
///
/// Implementations must be safe to share across threads and should keep IDs for
/// at least as long as the sender retries.
pub trait DeliveryDeduper {
    /// Records `delivery_id`. Returns `true` if it was new, `false` if already seen.
    fn record_if_new(&self, delivery_id: &str) -> bool;
}

/// A verified delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDelivery {
    /// The `X-Tessera-Delivery-ID` value.
    pub delivery_id: String,
    /// The `X-Tessera-Event-Type` value (empty if the header is absent).
    pub event_type: String,
    /// The raw request body, exactly as it was signed.
    pub body: Vec<u8>,
}

/// Verifies the signature against `secrets` in constant time, then checks idempotency.
///
/// The signature is checked before the deduper is touched, so an unauthenticated
/// request cannot fill the ID store. Pass every active secret during a rotation.
/// Every secret is compared even after a match, so timing does not reveal which
/// one matched.
pub fn verify_delivery(
    secrets: &[&str],
    signature_header: Option<&str>,
    event_type: Option<&str>,
    delivery_id: Option<&str>,
    body: &[u8],
    deduper: Option<&dyn DeliveryDeduper>,
) -> Result<VerifiedDelivery, WebhookError> {
    if secrets.is_empty() {
        return Err(WebhookError::NoSecrets);
    }
    let provided = signature_header.ok_or(WebhookError::InvalidSignature)?;
    if !provided.starts_with(SIGNATURE_PREFIX) {
        return Err(WebhookError::InvalidSignature);
    }
    let mut matched = false;
    for secret in secrets {
        let expected = format!("{SIGNATURE_PREFIX}{}", to_hex(&hmac_sha256(secret.as_bytes(), body)));
        matched |= constant_time_eq(expected.as_bytes(), provided.as_bytes());
    }
    if !matched {
        return Err(WebhookError::InvalidSignature);
    }

    let delivery_id = delivery_id
        .filter(|id| !id.is_empty())
        .ok_or(WebhookError::MissingHeader(HEADER_DELIVERY_ID))?;
    if let Some(deduper) = deduper {
        if !deduper.record_if_new(delivery_id) {
            return Err(WebhookError::DuplicateDelivery);
        }
    }
    Ok(VerifiedDelivery {
        delivery_id: delivery_id.to_string(),
        event_type: event_type.unwrap_or_default().to_string(),
        body: body.to_vec(),
    })
}

/// HMAC-SHA256 (RFC 2104), built on `sha2` so no extra dependency is needed.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; SHA256_BLOCK_LEN];
    if key.len() > SHA256_BLOCK_LEN {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; SHA256_BLOCK_LEN];
    let mut outer_pad = [0x5cu8; SHA256_BLOCK_LEN];
    for i in 0..SHA256_BLOCK_LEN {
        inner_pad[i] ^= block[i];
        outer_pad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Equality that always scans the full length, so the position of a mismatch
/// does not leak through timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
