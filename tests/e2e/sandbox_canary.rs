//! Continuous concurrent sandbox canary (issue #602 / #67).
//! Run with `TESSERA_SANDBOX_API=http://localhost:4000 cargo test --test sandbox_canary`.
use std::time::Duration;

#[tokio::test]
async fn concurrent_tenant_canary_never_crosses_rls_boundary() {
    let Ok(api) = std::env::var("TESSERA_SANDBOX_API") else { return };
    let client = reqwest::Client::new();
    let mut tasks = Vec::new();
    for i in 0..16u32 {
        let client = client.clone(); let api = api.clone();
        tasks.push(tokio::spawn(async move {
            let tenant = format!("canary-{i}");
            let response = client.get(format!("{api}/sandbox/status"))
                .header("X-Sandbox-Tenant-ID", &tenant).send().await?;
            let status = response.error_for_status()?.json::<serde_json::Value>().await?;
            if status.get("tenant_id").and_then(|v| v.as_str()) != Some(tenant.as_str()) { return Err("tenant isolation violation"); }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        }));
    }
    let deadline = tokio::time::sleep(Duration::from_secs(15));
    tokio::pin!(deadline);
    for task in tasks {
        tokio::select! { result = task => { result.expect("canary task panicked").expect("sandbox canary failed"); }, _ = &mut deadline => panic!("sandbox canary timed out") }
    }
}
