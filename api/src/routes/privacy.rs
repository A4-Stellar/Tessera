//! `POST /v1/admin/privacy/erase/:subject_id` - GDPR cryptographic erasure (issue #47).
//!
//! Deletes the subject's key material. The audit log and its MMR proofs are not modified. Requires the admin
//! bearer token (`RWA_ADMIN_TOKEN`), the same check the forensics replay uses.

use axum::{
    extract::Path,
    http::{header, HeaderMap, StatusCode},
    Json,
};
use serde::Serialize;

use crate::audit::erasure::{erase_subject, global_store};
use crate::audit::erasure_keyring;
use crate::services::db_handle;

#[derive(Debug, Serialize)]
pub struct EraseResponse {
    pub subject_id: String,
    /// `true` when key material existed and was deleted; `false` when the subject had none (already erased).
    pub shredded: bool,
}

fn is_admin(headers: &HeaderMap) -> bool {
    let expected = std::env::var("RWA_ADMIN_TOKEN").unwrap_or_default();
    if expected.is_empty() {
        return false;
    }
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|supplied| supplied == expected)
}

pub async fn erase(
    headers: HeaderMap,
    Path(subject_id): Path<String>,
) -> Result<Json<EraseResponse>, (StatusCode, String)> {
    if !is_admin(&headers) {
        return Err((StatusCode::UNAUTHORIZED, "admin token required".to_string()));
    }
    if subject_id.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "subject_id must not be empty".to_string()));
    }
    // Shred the durable keyring row when Postgres is configured, and the in-memory copy in every case.
    let memory_shredded = erase_subject(global_store(), &subject_id);
    let row_shredded = match db_handle::pool() {
        Some(pool) => erasure_keyring::shred(pool, &subject_id)
            .await
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, format!("keyring shred failed: {e:?}")))?,
        None => false,
    };
    Ok(Json(EraseResponse { subject_id, shredded: memory_shredded || row_shredded }))
}
