//! Cloudflare KV edge cache invalidation client (Issue #41).
//!
//! On each Soroban polling cycle, pushes the list of invalidated
//! contract IDs to Cloudflare KV so edge workers bypass cache for affected assets.

use std::time::Duration;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use tracing::{debug, warn};

#[derive(Debug, Clone)]
pub struct CloudflareKvConfig {
    pub account_id: String,
    pub namespace_id: String,
    pub api_token: String,
    pub base_url: String,
}

impl CloudflareKvConfig {
    pub fn from_env() -> Option<Self> {
        let account_id = std::env::var("CF_ACCOUNT_ID").ok()?;
        let namespace_id = std::env::var("CF_KV_NAMESPACE_ID").ok()?;
        let api_token = std::env::var("CF_API_TOKEN").ok()?;
        if account_id.is_empty() || namespace_id.is_empty() || api_token.is_empty() {
            return None;
        }
        let base_url = std::env::var("CF_API_BASE_URL")
            .unwrap_or_else(|_| "https://api.cloudflare.com/client/v4".to_string());
        Some(Self {
            account_id,
            namespace_id,
            api_token,
            base_url,
        })
    }
}

pub struct CloudflareKvInvalidator {
    config: CloudflareKvConfig,
    client: reqwest::Client,
}

impl CloudflareKvInvalidator {
    pub fn new(config: CloudflareKvConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default();
        Self { config, client }
    }

    /// Push list of invalidated contract IDs to Cloudflare KV with a 60-second TTL.
    pub async fn push_invalidations(&self, contract_ids: &[String]) -> Result<(), String> {
        if contract_ids.is_empty() {
            return Ok(());
        }

        let url = format!(
            "{}/accounts/{}/storage/kv/namespaces/{}/values/invalidated_contracts",
            self.config.base_url.trim_end_matches('/'),
            self.config.account_id,
            self.config.namespace_id
        );

        let json_body = match serde_json::to_string(contract_ids) {
            Ok(j) => j,
            Err(e) => return Err(format!("failed to serialize invalidations: {e}")),
        };

        let req = self
            .client
            .put(&url)
            .query(&[("expiration_ttl", "60")])
            .header("Authorization", format!("Bearer {}", self.config.api_token))
            .header("Content-Type", "application/json")
            .body(json_body);

        match req.send().await {
            Ok(resp) => {
                if resp.status().is_success() {
                    debug!(count = contract_ids.len(), "pushed contract invalidations to Cloudflare KV");
                    Ok(())
                } else {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    warn!(status = %status, response = %text, "failed to push invalidations to Cloudflare KV");
                    Err(format!("Cloudflare KV responded with status {status}: {text}"))
                }
            }
            Err(e) => {
                warn!(error = %e, "network error pushing invalidations to Cloudflare KV");
                Err(format!("Cloudflare KV request error: {e}"))
            }
        }
    }

    /// Publish the API's effective tenant policy for the edge Durable Object.
    pub async fn push_tenant_rate_limit(
        &self,
        tenant_id: &str,
        capacity: u32,
        refill_per_second: f64,
    ) -> Result<(), String> {
        let encoded_tenant = url::form_urlencoded::byte_serialize(tenant_id.as_bytes()).collect::<String>();
        let url = format!(
            "{}/accounts/{}/storage/kv/namespaces/{}/values/tenant-rate-limit%3A{}",
            self.config.base_url.trim_end_matches('/'),
            self.config.account_id,
            self.config.namespace_id,
            encoded_tenant
        );
        let window_limit = (capacity as f64 + refill_per_second * 60.0).ceil() as u32;
        let body = serde_json::json!({ "windowLimit": window_limit });
        let response = self
            .client
            .put(url)
            .header("Authorization", format!("Bearer {}", self.config.api_token))
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|error| format!("Cloudflare tenant-limit KV request failed: {error}"))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(format!("Cloudflare tenant-limit KV returned {}", response.status()))
        }
    }

    pub async fn push_signed_stellar_toml(&self, document: &str, signing_key: &SigningKey) -> Result<(), String> {
        let encoded_signature = URL_SAFE_NO_PAD.encode(signing_key.sign(document.as_bytes()).to_bytes());
        let body = serde_json::json!({
            "document": document,
            "signature": encoded_signature,
        });
        let url = format!(
            "{}/accounts/{}/storage/kv/namespaces/{}/values/stellar-toml",
            self.config.base_url.trim_end_matches('/'),
            self.config.account_id,
            self.config.namespace_id
        );
        let response = self
            .client
            .put(url)
            .header("Authorization", format!("Bearer {}", self.config.api_token))
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|error| format!("Cloudflare stellar.toml KV request failed: {error}"))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(format!("Cloudflare stellar.toml KV returned {}", response.status()))
        }
    }
}

pub fn start_stellar_toml_publisher() {
    let Some(config) = CloudflareKvConfig::from_env() else {
        return;
    };
    let Ok(seed) = std::env::var("STELLAR_TOML_SIGNING_KEY").and_then(|value| {
        hex::decode(value).map_err(|error| std::env::VarError::NotUnicode(error.to_string().into()))
    }) else {
        return;
    };
    let Ok(seed): Result<[u8; 32], _> = seed.try_into() else {
        return;
    };
    let publisher = CloudflareKvInvalidator::new(config);
    let signing_key = SigningKey::from_bytes(&seed);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            let document = crate::routes::sep24::render_stellar_toml();
            if let Err(error) = publisher
                .push_signed_stellar_toml(&document, &signing_key)
                .await
            {
                warn!(%error, "failed to publish signed stellar.toml to Cloudflare KV");
            }
            interval.tick().await;
        }
    });
}
