//! `tessera verify` — local pre-deployment verification orchestration.

use std::io::Write;
use std::path::Path;
use std::process::Command;

use serde::Serialize;
use serde_json::{json, Value};

use crate::error::CliError;
use crate::options::VerifyArgs;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate lives inside the repository")
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

struct CommandOutput {
    stdout: String,
    stderr: String,
    success: bool,
}

fn run_command(program: &str, args: &[&str]) -> Result<CommandOutput, CliError> {
    let output = Command::new(program)
        .args(args)
        .current_dir(repo_root())
        .output()
        .map_err(|error| CliError::Config(format!("cannot run '{program}': {error}")))?;
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        success: output.status.success(),
    })
}

fn wasm_size_findings(args: &VerifyArgs, findings: &mut Vec<Finding>) -> Result<(), CliError> {
    let python = std::env::var("PYTHON").unwrap_or_else(|_| "python3".to_string());
    let wasm_dir = args
        .wasm_dir
        .clone()
        .unwrap_or_else(|| repo_root().join("contracts/target/wasm32-unknown-unknown/release"));
    let script = repo_root().join("scripts/check_wasm_size.py");
    let budget = repo_root().join("contracts/size_budget.json");
    let mut cmd_args = vec![
        script.to_string_lossy().into_owned(),
        "--dir".to_string(),
        wasm_dir.to_string_lossy().into_owned(),
        "--budget".to_string(),
        budget.to_string_lossy().into_owned(),
        "--json".to_string(),
    ];
    if let Some(contract) = &args.contract {
        cmd_args.push("--contract".to_string());
        cmd_args.push(contract.clone());
    }
    let output = run_command(
        &python,
        &cmd_args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let report: Value = serde_json::from_str(&output.stdout).map_err(|error| {
        CliError::Config(format!("check_wasm_size.py produced invalid JSON: {error}"))
    })?;
    if let Some(items) = report.get("findings").and_then(Value::as_array) {
        for item in items {
            findings.push(Finding {
                rule_id: "wasm-size-budget".to_string(),
                severity: "error".to_string(),
                message: format!(
                    "{} is {} bytes, over budget by {} bytes",
                    item["contract"].as_str().unwrap_or("unknown"),
                    item["size_bytes"],
                    item["over_by"]
                ),
                file: item["file"].as_str().map(str::to_string),
                line: None,
            });
        }
    }
    Ok(())
}

fn ast_findings(args: &VerifyArgs, findings: &mut Vec<Finding>) -> Result<(), CliError> {
    let manifest = repo_root().join("scripts/security/Cargo.toml");
    let dir = args
        .contract
        .as_ref()
        .map(|contract| repo_root().join("contracts").join(contract))
        .unwrap_or_else(|| repo_root().join("contracts"));
    let manifest = manifest.to_string_lossy().into_owned();
    let dir = dir.to_string_lossy().into_owned();
    let output = run_command(
        "cargo",
        &[
            "run",
            "--quiet",
            "--manifest-path",
            &manifest,
            "--bin",
            "analyze-soroban-ast",
            "--",
            "--dir",
            &dir,
            "--json",
        ],
    )?;
    let report: Value = serde_json::from_str(&output.stdout)
        .map_err(|error| CliError::Config(format!("AST scanner produced invalid JSON: {error}")))?;
    if let Some(items) = report.get("findings").and_then(Value::as_array) {
        for item in items {
            findings.push(Finding {
                rule_id: "soroban-reentrancy".to_string(),
                severity: "error".to_string(),
                message: format!(
                    "storage write at {}:{} followed by external call at {}:{}",
                    item["storage_write_line"],
                    item["storage_write_col"],
                    item["external_call_line"],
                    item["external_call_col"]
                ),
                file: item["file"].as_str().map(str::to_string),
                line: item["storage_write_line"].as_u64().map(|line| line as u32),
            });
        }
    }
    Ok(())
}

fn tool_finding(program: &str, output: &CommandOutput, rule_id: &str) -> Finding {
    let detail = if output.stderr.trim().is_empty() {
        output.stdout.trim()
    } else {
        output.stderr.trim()
    };
    let detail: String = detail.chars().take(600).collect();
    Finding {
        rule_id: rule_id.to_string(),
        severity: "error".to_string(),
        message: format!("{program} failed: {detail}"),
        file: None,
        line: None,
    }
}

fn sarif(findings: &[Finding]) -> Value {
    let rules: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.rule_id.replace('-', " ")},
            })
        })
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let mut result = json!({
                "ruleId": finding.rule_id,
                "level": finding.severity,
                "message": {"text": finding.message},
            });
            if let (Some(file), line) = (&finding.file, finding.line) {
                let mut location = json!({
                    "physicalLocation": {"artifactLocation": {"uri": file}}
                });
                if let Some(line) = line {
                    location["physicalLocation"]["region"] = json!({"startLine": line});
                }
                result["locations"] = json!([location]);
            }
            result
        })
        .collect();
    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "tessera-verify", "version": env!("CARGO_PKG_VERSION"), "rules": rules}},
            "results": results,
        }],
    })
}

/// Run the requested checks and print a unified JSON or SARIF report.
pub fn run<W: Write>(args: &VerifyArgs, output: &mut W) -> Result<(), CliError> {
    let mut findings = Vec::new();
    let mut checks = Vec::new();

    wasm_size_findings(args, &mut findings)?;
    checks.push("wasm-size");
    if !args.skip_ast {
        ast_findings(args, &mut findings)?;
        checks.push("ast-scanner");
    }
    if !args.skip_tests {
        let manifest = repo_root()
            .join("contracts/Cargo.toml")
            .to_string_lossy()
            .into_owned();
        let result = run_command("cargo", &["test", "--quiet", "--manifest-path", &manifest])?;
        if !result.success {
            findings.push(tool_finding("cargo test", &result, "cargo-test"));
        }
        checks.push("cargo-test");
    }
    if args.kani {
        let result = run_command("cargo", &["kani", "--workspace"])?;
        if !result.success {
            findings.push(tool_finding("cargo kani", &result, "kani-proof"));
        }
        checks.push("kani");
    }
    if args.mutation {
        let result = run_command("cargo", &["mutants", "--workspace"])?;
        if !result.success {
            findings.push(tool_finding("cargo mutants", &result, "mutation-test"));
        }
        checks.push("mutation");
    }

    let report = if args.sarif {
        sarif(&findings)
    } else {
        json!({
            "ok": findings.is_empty(),
            "checks": checks,
            "findings": findings,
        })
    };
    let text = serde_json::to_string_pretty(&report)
        .map_err(|error| CliError::Config(format!("cannot serialize report: {error}")))?;
    if let Some(path) = &args.output {
        std::fs::write(path, format!("{text}\n")).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
    } else {
        writeln!(output, "{text}").map_err(|source| CliError::PromptIo { source })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_has_required_top_level_fields() {
        let report = sarif(&[Finding {
            rule_id: "wasm-size-budget".to_string(),
            severity: "error".to_string(),
            message: "too large".to_string(),
            file: Some("x.wasm".to_string()),
            line: None,
        }]);
        assert_eq!(report["version"], "2.1.0");
        assert_eq!(
            report["runs"][0]["results"][0]["ruleId"],
            "wasm-size-budget"
        );
        assert_eq!(
            report["runs"][0]["tool"]["driver"]["rules"][0]["id"],
            "wasm-size-budget"
        );
    }
}
