//! `POST /v1/admin/subscriptions/token` - issues a GraphQL subscription bearer token for a tenant (issue #45).
//! Requires the admin bearer token. The token is signed with `GRAPHQL_SUBSCRIPTION_SECRET`.

use axum::{
    http::{header, HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};

use crate::graphql::subscriptions::{now_secs, HmacVerifier};

/// Longest token lifetime the issuer will sign.
pub const MAX_TOKEN_TTL_SECS: u64 = 24 * 3600;

#[derive(Debug, Deserialize)]
pub struct IssueBody {
    pub tenant_id: String,
    pub ttl_secs: u64,
}

#[derive(Debug, Serialize)]
pub struct IssueResponse {
    pub token: String,
    pub expires_at: u64,
}

fn is_admin(headers: &HeaderMap) -> bool {
    let expected = std::env::var("RWA_ADMIN_TOKEN").unwrap_or_default();
    !expected.is_empty()
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|supplied| supplied == expected)
}

pub async fn issue(
    headers: HeaderMap,
    Json(body): Json<IssueBody>,
) -> Result<Json<IssueResponse>, (StatusCode, String)> {
    if !is_admin(&headers) {
        return Err((StatusCode::UNAUTHORIZED, "admin token required".to_string()));
    }
    if body.tenant_id.trim().is_empty() || body.tenant_id.contains('|') {
        return Err((StatusCode::BAD_REQUEST, "tenant_id must be non-empty and must not contain '|'".to_string()));
    }
    if body.ttl_secs == 0 || body.ttl_secs > MAX_TOKEN_TTL_SECS {
        return Err((StatusCode::BAD_REQUEST, format!("ttl_secs must be 1..={MAX_TOKEN_TTL_SECS}")));
    }
    let secret = std::env::var("GRAPHQL_SUBSCRIPTION_SECRET").unwrap_or_default();
    if secret.is_empty() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "GRAPHQL_SUBSCRIPTION_SECRET is not set".to_string()));
    }
    let expires_at = now_secs() + body.ttl_secs;
    let token = HmacVerifier::new(secret.into_bytes()).issue(&body.tenant_id, expires_at);
    Ok(Json(IssueResponse { token, expires_at }))
}
