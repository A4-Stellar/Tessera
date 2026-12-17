//! End-to-end HTTP checks that the newly mounted routes exist in the real
//! binary's router. The indexer has no seeded assets, so handler-level "asset
//! not found" bodies are the positive signal that a path reached its handler
//! (an unmounted path would return Axum's empty 404 instead).

use std::io::{BufRead, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::Value;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Minimal Soroban RPC stub. It answers `simulateTransaction` with a boolean
/// `true` return value, which is enough for compliance pre-flight reads.
fn spawn_rpc_stub() -> String {
    use stellar_xdr::curr::{Limits, ScVal, WriteXdr};

    let result = ScVal::Bool(true).to_xdr_base64(Limits::none()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let result = result.clone();
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut reader = std::io::BufReader::new(&stream);
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    return;
                }
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let response = serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": {
                        "results": [{"xdr": result}],
                        "latestLedger": 100,
                        "cost": {"cpuInsns": "1200", "memBytes": 4096,
                                 "footprint": {"readBytes": "256", "writeBytes": "128"}},
                        "minResourceFee": "200"
                    }
                })
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                );
            });
        }
    });
    url
}

async fn wait_until_ready(client: &reqwest::Client, url: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if client.get(format!("{url}/health")).send().await.is_ok() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("API did not become ready");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn all_new_routes_are_mounted() {
    let rpc = spawn_rpc_stub();
    let port = 18_121u16;
    let base = format!("http://127.0.0.1:{port}");
    let child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_tessera-api"))
            .env("PORT", port.to_string())
            .env("RUST_LOG", "error")
            .env("RWA_RPC_URLS", rpc)
            .env(
                "RWA_REGISTRY_ID",
                "CBX5SMLTXX6JP4HA5GQIO2V6QM7WCUGL2GZ6D4U773HMRI6RXISKPUR3",
            )
            .env(
                "RWA_DIVIDEND_ID",
                "CAR4XY3CEBQWFOL27JEWFW34KXSIZA7RFKDQMEIV7ZU723RWY37I2SYX",
            )
            .env(
                "RWA_READ_SOURCE",
                "GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA",
            )
            .env("RWA_ADMIN_TOKEN", "test-admin-token")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn tessera-api"),
    );
    let _child = child;
    let client = reqwest::Client::new();
    wait_until_ready(&client, &base).await;

    // POST /v1/compliance/batch-check — an empty NDJSON body is rejected by
    // the handler with 400; an unmounted path would 404.
    let response = client
        .post(format!("{base}/v1/compliance/batch-check"))
        .body("")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400, "batch-check route not mounted");

    // GET /v1/assets/:id/holders?at_ledger=N and /state?at_ledger=N
    for path in [
        "/v1/assets/1/holders?at_ledger=5",
        "/v1/assets/1/state?at_ledger=5",
    ] {
        let response = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(response.status(), 404, "{path} should reach its handler");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "not_found", "{path} handler did not run");
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|m| m.contains("no asset with id 1")),
            "{path} returned an unexpected 404: {body}"
        );
    }

    // POST /v1/admin/forensics/replay — admin auth runs before asset lookup.
    let response = client
        .post(format!(
            "{base}/v1/admin/forensics/replay?asset_id=1&from_ledger=1&to_ledger=2"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        401,
        "forensics route not mounted or not protected"
    );

    // POST /v1/simulate — invalid envelope is a handler-level 400.
    let response = client
        .post(format!("{base}/v1/simulate"))
        .json(&serde_json::json!({"tx": "not-xdr"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400, "simulate route not mounted");

    // A valid intent against an unknown asset is a handler-level 404.
    let response = client
        .post(format!("{base}/v1/simulate"))
        .json(&serde_json::json!({
            "action": "transfer", "asset_id": 999,
            "from": "GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA",
            "to": "GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA",
            "amount": "1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let body: Value = response.json().await.unwrap();
    assert!(body["message"]
        .as_str()
        .is_some_and(|m| m.contains("no asset with id 999")));

    // OpenAPI schema is served with the simulation path included.
    let openapi: Value = client
        .get(format!("{base}/openapi.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(openapi["paths"].get("/v1/simulate").is_some());
}
