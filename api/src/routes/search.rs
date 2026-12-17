//! Hybrid PostgreSQL full-text and pgvector asset search.

use axum::{
    extract::{Query, State},
    http::HeaderMap,
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use super::ApiError;
use crate::{indexer::AppState, middleware::tenant::tenant_id_from_header};

const DEFAULT_PAGE_SIZE: i64 = 20;
const MAX_PAGE_SIZE: i64 = 100;
const EMBEDDING_DIMENSIONS: usize = 384;

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub q: String,
    pub asset_type: Option<String>,
    pub jurisdiction: Option<String>,
    pub min_tvl: Option<String>,
    pub compliance_status: Option<String>,
    pub lifecycle_state: Option<String>,
    /// A comma-separated 384-dimensional query embedding for cosine ranking.
    /// Callers without an embedding receive lexical-only results.
    pub embedding: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    #[serde(default)]
    pub explain: bool,
}

#[derive(Debug, Serialize)]
pub struct SearchScoreBreakdown {
    pub full_text: f64,
    pub cosine_similarity: f64,
}

#[derive(Debug, Serialize)]
pub struct SearchResult {
    pub id: i64,
    pub title: String,
    pub asset_type: String,
    pub jurisdiction: Option<String>,
    pub tvl: String,
    pub compliance_status: String,
    pub lifecycle_state: String,
    pub score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<SearchScoreBreakdown>,
}

#[derive(Debug, Serialize)]
pub struct SearchResponse {
    pub results: Vec<SearchResult>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, FromRow)]
struct SearchRow {
    id: i64,
    title: String,
    asset_type: String,
    jurisdiction: Option<String>,
    tvl: String,
    compliance_status: String,
    lifecycle_state: String,
    score: f64,
    fts_score: f64,
    vector_score: f64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Cursor {
    score: f64,
    id: i64,
}

fn parse_embedding(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else { return Ok(None) };
    let values = raw.split(',').map(str::trim).collect::<Vec<_>>();
    if values.len() != EMBEDDING_DIMENSIONS {
        return Err(ApiError::BadRequest(format!(
            "embedding must contain exactly {EMBEDDING_DIMENSIONS} values"
        )));
    }
    let mut parsed = Vec::with_capacity(EMBEDDING_DIMENSIONS);
    for value in values {
        let number = value
            .parse::<f32>()
            .ok()
            .filter(|number| number.is_finite())
            .ok_or_else(|| ApiError::BadRequest("embedding values must be finite numbers".into()))?;
        parsed.push(number.to_string());
    }
    Ok(Some(format!("[{}]", parsed.join(","))))
}

fn decode_cursor(raw: Option<&str>) -> Result<Option<Cursor>, ApiError> {
    raw.map(|raw| {
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| ApiError::BadRequest("invalid search cursor".into()))?;
        let cursor: Cursor = serde_json::from_slice(&bytes)
            .map_err(|_| ApiError::BadRequest("invalid search cursor".into()))?;
        if !cursor.score.is_finite() || cursor.id < 0 {
            return Err(ApiError::BadRequest("invalid search cursor".into()));
        }
        Ok(cursor)
    })
    .transpose()
}

fn encode_cursor(row: &SearchRow) -> String {
    URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&Cursor {
            score: row.score,
            id: row.id,
        })
        .expect("cursor serializes"),
    )
}

/// Search tenant-visible asset metadata and prospectus summaries using weighted
/// PostgreSQL full-text ranking, optionally blended with pgvector cosine similarity.
pub async fn search_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SearchQuery>,
) -> Result<Json<SearchResponse>, ApiError> {
    let query_text = query.q.trim();
    if query_text.is_empty() || query_text.len() > 512 {
        return Err(ApiError::BadRequest("q must contain 1 to 512 characters".into()));
    }
    let min_tvl = query
        .min_tvl
        .as_deref()
        .map(|value| {
            value
                .parse::<i64>()
                .ok()
                .filter(|amount| *amount >= 0)
                .ok_or_else(|| ApiError::BadRequest("min_tvl must be a non-negative integer".into()))
        })
        .transpose()?;
    let tenant_id = headers
        .get("x-tenant-id")
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(tenant_id_from_header)
                .ok_or_else(|| ApiError::BadRequest("invalid x-tenant-id".into()))
        })
        .transpose()?;
    let embedding = parse_embedding(query.embedding.as_deref())?;
    let cursor = decode_cursor(query.cursor.as_deref())?;
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let Some(db) = state.search_db.as_ref() else {
        return Err(ApiError::Unavailable("search database is not configured".into()));
    };

    // All user-provided values are bound parameters; only this fixed SQL is sent.
    // `ts_rank_cd` normalization gives a bounded, BM25-style lexical component.
    let rows = sqlx::query_as::<_, SearchRow>(
        r#"
        WITH parsed AS (
            SELECT websearch_to_tsquery('english', $1) AS tsq
        ), visible AS (
            SELECT DISTINCT ON (d.asset_id) d.*
            FROM asset_search_documents AS d
            CROSS JOIN parsed
            WHERE (d.tenant_id IS NULL OR d.tenant_id = $3)
              AND (d.search_vector @@ parsed.tsq OR ($2::text IS NOT NULL AND d.embedding IS NOT NULL))
              AND ($4::text IS NULL OR d.asset_type = $4)
              AND ($5::text IS NULL OR d.jurisdiction = $5)
              AND ($6::bigint IS NULL OR d.tvl >= $6)
              AND ($7::text IS NULL OR d.compliance_status = $7)
              AND ($8::text IS NULL OR d.lifecycle_state = $8)
            ORDER BY d.asset_id, (d.tenant_id = $3) DESC NULLS LAST
        ), ranked AS (
            SELECT d.asset_id AS id, d.title, d.asset_type, d.jurisdiction,
                   d.tvl::text AS tvl, d.compliance_status, d.lifecycle_state,
                   ts_rank_cd(d.search_vector, parsed.tsq, 32)::float8 AS fts_score,
                   CASE
                       WHEN $2::text IS NULL OR d.embedding IS NULL THEN 0::float8
                       ELSE GREATEST(0::float8, 1::float8 - (d.embedding <=> $2::vector))
                   END AS vector_score
                        FROM visible AS d
            CROSS JOIN parsed
        ), scored AS (
            SELECT *,
                   CASE WHEN $2::text IS NULL THEN fts_score
                        ELSE 0.65 * (fts_score / (fts_score + 1.0)) + 0.35 * vector_score
                   END AS score
            FROM ranked
        )
        SELECT id, title, asset_type, jurisdiction, tvl, compliance_status,
               lifecycle_state, score, fts_score, vector_score
        FROM scored
        WHERE ($9::float8 IS NULL OR score < $9 OR (score = $9 AND id > $10))
        ORDER BY score DESC, id ASC
        LIMIT $11
        "#,
    )
    .bind(query_text)
    .bind(embedding)
    .bind(tenant_id)
    .bind(query.asset_type)
    .bind(query.jurisdiction)
    .bind(min_tvl)
    .bind(query.compliance_status)
    .bind(query.lifecycle_state)
    .bind(cursor.as_ref().map(|cursor| cursor.score))
    .bind(cursor.as_ref().map(|cursor| cursor.id))
    .bind(limit + 1)
    .fetch_all(db.route("SELECT id FROM asset_search_documents"))
    .await
    .map_err(|error| {
        tracing::error!(%error, "asset search query failed");
        ApiError::Unavailable("search query failed".into())
    })?;

    let has_more = rows.len() as i64 > limit;
    let mut rows = rows.into_iter().take(limit as usize).collect::<Vec<_>>();
    let next_cursor = if has_more {
        rows.last().map(encode_cursor)
    } else {
        None
    };
    let results = rows
        .into_iter()
        .map(|row| SearchResult {
            id: row.id,
            title: row.title,
            asset_type: row.asset_type,
            jurisdiction: row.jurisdiction,
            tvl: row.tvl,
            compliance_status: row.compliance_status,
            lifecycle_state: row.lifecycle_state,
            score: row.score,
            explanation: query.explain.then_some(SearchScoreBreakdown {
                full_text: row.fts_score,
                cosine_similarity: row.vector_score,
            }),
        })
        .collect();

    Ok(Json(SearchResponse { results, next_cursor }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_query_embedding_dimensions_and_values() {
        assert!(parse_embedding(Some("1,2")).is_err());
        assert!(parse_embedding(Some(&format!("{}", vec!["NaN"; EMBEDDING_DIMENSIONS].join(",")))).is_err());
        let valid = vec!["0.1"; EMBEDDING_DIMENSIONS].join(",");
        assert_eq!(parse_embedding(Some(&valid)).unwrap().unwrap().starts_with('['), true);
    }

    #[test]
    fn cursor_round_trips() {
        let row = SearchRow {
            id: 8,
            title: "Asset".into(),
            asset_type: "real_estate".into(),
            jurisdiction: None,
            tvl: "10".into(),
            compliance_status: "approved".into(),
            lifecycle_state: "active".into(),
            score: 0.75,
            fts_score: 0.5,
            vector_score: 0.9,
        };
        assert_eq!(decode_cursor(Some(&encode_cursor(&row))).unwrap().unwrap().id, row.id);
    }
}
