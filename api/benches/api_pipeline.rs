//! End-to-end Axum API middleware pipeline benchmark.

#[path = "../src/middleware/pii_scrubber.rs"]
mod pii_scrubber;

use axum::{
    body::Body,
    http::Request,
    middleware,
    routing::get,
    Router,
};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use tower::ServiceExt;

fn bench(c: &mut Criterion) {
    let app = Router::new()
        .route(
            "/v1/assets",
            get(|| async {
                axum::Json(serde_json::json!({
                    "asset": "USDC",
                    "email": "alice@example.com",
                    "holder": "GABC"
                }))
            }),
        )
        .layer(middleware::from_fn(pii_scrubber::pii_scrub_middleware));

    let runtime = tokio::runtime::Runtime::new().unwrap();
    c.bench_function("api_pipeline_p50_p99_slo_100ms", |bencher| {
        bencher.iter(|| {
            runtime.block_on(async {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/assets")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            black_box(response.status());
            })
        });
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
