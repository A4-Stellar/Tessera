//! Multi-region KMS failover and audited signing (#578).
//!
//! * [`MultiRegionKmsClient`] wraps one [`KmsClient`] per region. Requests go to
//!   healthy regions in the configured order. A region that fails
//!   `max_failures` times in a row is taken out of rotation for `cooldown`, and
//!   is only retried when every other region has also failed. The replicas of a
//!   multi-region key share key material and public key, so any region can
//!   produce a valid signature.
//! * [`sign_and_audit`] is the only signing path for privileged jobs. It runs the
//!   [`SigningPolicy`] first, so the KMS is never called for a refused envelope.
//!   After signing it appends the SHA-256 of the signed XDR to the
//!   [`AuditLog`]. If that append fails, the signature is discarded, so no
//!   signature leaves the process without a matching audit entry.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;
use sha2::{Digest, Sha256};
use stellar_xdr::curr::{Limits, TransactionEnvelope, WriteXdr};
use tokio::sync::Mutex;

use crate::audit::{AuditAction, AuditError, AuditLog};

use super::kms::{
    KmsClient, KmsError, KmsSignRequest, KmsSignResponse, KmsSigner, SignerError,
};
use super::policy::{PolicyViolation, SigningPolicy, SpendTracker};

/// One region's KMS endpoint, with a label used in logs and audit details.
pub struct Region {
    pub name: String,
    pub client: Arc<dyn KmsClient>,
}

#[derive(Default, Clone, Copy)]
struct RegionHealth {
    consecutive_failures: u32,
    down_until: Option<Instant>,
}

/// Fails over between regional KMS clients, with per-region health tracking.
pub struct MultiRegionKmsClient {
    regions: Vec<Region>,
    health: Mutex<Vec<RegionHealth>>,
    max_failures: u32,
    cooldown: Duration,
}

/// Result of probing one region with `GetPublicKey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionProbe {
    pub region: String,
    pub healthy: bool,
}

impl MultiRegionKmsClient {
    /// `max_failures` must be at least 1. A region is taken out of rotation
    /// after that many failures in a row.
    pub fn new(regions: Vec<Region>, max_failures: u32, cooldown: Duration) -> Self {
        let health = vec![RegionHealth::default(); regions.len()];
        Self {
            regions,
            health: Mutex::new(health),
            max_failures: max_failures.max(1),
            cooldown,
        }
    }

    /// Region indices in the order to try: those not in cooldown first, in
    /// configured order, then those in cooldown as a last resort.
    async fn attempt_order(&self) -> Vec<usize> {
        let health = self.health.lock().await;
        let now = Instant::now();
        let mut up = Vec::new();
        let mut down = Vec::new();
        for (index, state) in health.iter().enumerate() {
            match state.down_until {
                Some(until) if until > now => down.push(index),
                _ => up.push(index),
            }
        }
        up.extend(down);
        up
    }

    async fn record(&self, index: usize, succeeded: bool) {
        let mut health = self.health.lock().await;
        let state = &mut health[index];
        if succeeded {
            *state = RegionHealth::default();
        } else {
            state.consecutive_failures += 1;
            if state.consecutive_failures >= self.max_failures {
                state.consecutive_failures = 0;
                state.down_until = Some(Instant::now() + self.cooldown);
            }
        }
    }

    /// Asks every region for the public key of `key_id` and updates health
    /// from the result. Run this on a timer, so a region is taken out of
    /// rotation before a real signing request has to fail over.
    pub async fn probe(&self, key_id: &str) -> Vec<RegionProbe> {
        let mut results = Vec::with_capacity(self.regions.len());
        for (index, region) in self.regions.iter().enumerate() {
            let healthy = region.client.public_key(key_id).await.is_ok();
            self.record(index, healthy).await;
            results.push(RegionProbe {
                region: region.name.clone(),
                healthy,
            });
        }
        results
    }
}

#[async_trait]
impl KmsClient for MultiRegionKmsClient {
    async fn sign(&self, request: KmsSignRequest) -> Result<KmsSignResponse, KmsError> {
        if self.regions.is_empty() {
            return Err(KmsError::Config("no KMS regions configured".to_string()));
        }
        let mut last_error = None;
        for index in self.attempt_order().await {
            let region = &self.regions[index];
            match region.client.sign(request.clone()).await {
                Ok(response) => {
                    self.record(index, true).await;
                    return Ok(response);
                }
                Err(err) => {
                    tracing::warn!(region = %region.name, error = %err, "kms sign failed; failing over");
                    self.record(index, false).await;
                    last_error = Some(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| KmsError::Config("no KMS regions available".to_string())))
    }

    async fn public_key(&self, key_id: &str) -> Result<Vec<u8>, KmsError> {
        if self.regions.is_empty() {
            return Err(KmsError::Config("no KMS regions configured".to_string()));
        }
        let mut last_error = None;
        for index in self.attempt_order().await {
            match self.regions[index].client.public_key(key_id).await {
                Ok(key) => {
                    self.record(index, true).await;
                    return Ok(key);
                }
                Err(err) => {
                    self.record(index, false).await;
                    last_error = Some(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| KmsError::Config("no KMS regions available".to_string())))
    }
}

/// Why [`sign_and_audit`] did not return a signed envelope.
#[derive(Debug, thiserror::Error)]
pub enum SignAuditError {
    /// The policy refused the envelope. The KMS was not called.
    #[error("refused by signing policy: {0}")]
    Policy(#[from] PolicyViolation),
    /// Signing failed after the policy allowed the envelope.
    #[error(transparent)]
    Signer(#[from] SignerError),
    /// The signed envelope could not be serialised for hashing.
    #[error("could not encode the signed envelope: {0}")]
    Xdr(#[from] stellar_xdr::curr::Error),
    /// The audit append failed. The signature is discarded.
    #[error("audit append failed, signature withheld: {0}")]
    Audit(#[from] AuditError),
}

/// Checks the policy, signs `envelope`, and appends the signed XDR hash to the
/// audit log before returning the signed envelope.
#[allow(clippy::too_many_arguments)]
pub async fn sign_and_audit<C: KmsClient>(
    signer: &KmsSigner<C>,
    policy: &SigningPolicy,
    tracker: &SpendTracker,
    audit: &AuditLog,
    actor: &str,
    envelope: &TransactionEnvelope,
    network_passphrase: &str,
    now_unix: u64,
) -> Result<TransactionEnvelope, SignAuditError> {
    policy.authorize(envelope, tracker, now_unix)?;
    let signed = signer.sign_envelope(envelope, network_passphrase).await?;

    let signed_xdr = signed.to_xdr(Limits::none())?;
    let digest: [u8; 32] = Sha256::digest(&signed_xdr).into();
    let hash_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    audit
        .append(
            AuditAction::AdministrativeAction {
                action: "kms.sign_envelope".to_string(),
                details: json!({
                    "signed_xdr_sha256": hash_hex,
                    "key_id": signer.key_id(),
                }),
            },
            actor.to_string(),
            Some(hash_hex.clone()),
            json!({ "signed_xdr_sha256": hash_hex }),
        )
        .await?;

    Ok(signed)
}
