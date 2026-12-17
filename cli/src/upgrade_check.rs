//! `tessera upgrade-check` — compare live Soroban metadata with local schema.

use std::io::Write;
use std::path::Path;

use serde_json::{json, Value};
use stellar_xdr::curr::{Limits, ReadXdr, WriteXdr};

use crate::error::CliError;
use crate::options::UpgradeCheckArgs;

// The CLI only reads a subset of the schema (contract keys); storage kinds
// and their labels are for contract-side/tooling consumers.
#[allow(dead_code)]
#[path = "../../contracts/common/src/storage_schema_static.rs"]
mod storage_schema;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate lives inside the repository")
}

fn runtime() -> Result<tokio::runtime::Runtime, CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Rpc(format!("failed to start async runtime: {error}")))
}

async fn rpc_call(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value, CliError> {
    let response = client
        .post(url)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .map_err(|error| CliError::Rpc(error.to_string()))?;
    let body: Value = response
        .json()
        .await
        .map_err(|error| CliError::Rpc(error.to_string()))?;
    if let Some(error) = body.get("error") {
        return Err(CliError::Rpc(error.to_string()));
    }
    body.get("result")
        .cloned()
        .ok_or_else(|| CliError::Rpc(format!("{method} returned no result")))
}

fn ledger_entry(xdr_value: &str) -> Result<stellar_xdr::curr::LedgerEntry, CliError> {
    stellar_xdr::curr::LedgerEntry::from_xdr_base64(xdr_value, Limits::none())
        .map_err(|error| CliError::Rpc(format!("bad ledger entry XDR: {error}")))
}

fn key_to_string(value: &stellar_xdr::curr::ScVal) -> String {
    use stellar_xdr::curr::ScVal;
    match value {
        ScVal::Symbol(symbol) => symbol.to_string(),
        ScVal::String(string) => string.to_string(),
        ScVal::Bytes(bytes) => hex::encode(&bytes.0),
        other => format!("{other:?}"),
    }
}

fn size_budget(contract: &str) -> u64 {
    let path = repo_root().join("contracts/size_budget.json");
    let Ok(bytes) = std::fs::read(path) else {
        return 65_536;
    };
    let Ok(budget) = serde_json::from_slice::<Value>(&bytes) else {
        return 65_536;
    };
    budget
        .pointer(&format!("/contracts/{contract}"))
        .and_then(Value::as_u64)
        .or_else(|| budget.get("default").and_then(Value::as_u64))
        .unwrap_or(65_536)
}

/// Fetch the live contract instance and WASM code and compare them with the
/// local schema/size budget. Prints a JSON report to `output`.
pub fn run<W: Write>(args: &UpgradeCheckArgs, output: &mut W) -> Result<(), CliError> {
    runtime()?.block_on(async move {
        let client = reqwest::Client::new();
        let id_bytes = stellar_strkey::Contract::from_string(&args.contract_id)
            .map_err(|error| CliError::Config(format!("invalid contract id: {error}")))?
            .0;
        let instance_key =
            stellar_xdr::curr::LedgerKey::ContractData(stellar_xdr::curr::LedgerKeyContractData {
                contract: stellar_xdr::curr::ScAddress::Contract(stellar_xdr::curr::ContractId(
                    stellar_xdr::curr::Hash(id_bytes),
                )),
                key: stellar_xdr::curr::ScVal::LedgerKeyContractInstance,
                durability: stellar_xdr::curr::ContractDataDurability::Persistent,
            });
        let instance_key = instance_key
            .to_xdr_base64(Limits::none())
            .map_err(|error| CliError::Rpc(error.to_string()))?;
        let result = rpc_call(
            &client,
            &args.rpc,
            "getLedgerEntries",
            json!({"keys": [instance_key]}),
        )
        .await?;
        let entry = result
            .get("entries")
            .and_then(Value::as_array)
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.get("xdr"))
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::Rpc("contract instance not found on ledger".to_string()))?;
        let entry = ledger_entry(entry)?;
        let stellar_xdr::curr::LedgerEntryData::ContractData(instance) = &entry.data else {
            return Err(CliError::Rpc(
                "unexpected ledger entry for contract instance".to_string(),
            ));
        };
        let stellar_xdr::curr::ScVal::ContractInstance(contract_instance) = &instance.val else {
            return Err(CliError::Rpc(
                "contract instance value is not ScContractInstance".to_string(),
            ));
        };
        let wasm_hash = match &contract_instance.executable {
            stellar_xdr::curr::ContractExecutable::Wasm(hash) => hash.0,
            stellar_xdr::curr::ContractExecutable::StellarAsset => [0u8; 32],
        };
        let onchain_keys: Vec<String> = contract_instance
            .storage
            .as_ref()
            .map(|storage| {
                storage
                    .0
                    .iter()
                    .map(|entry| key_to_string(&entry.key))
                    .collect()
            })
            .unwrap_or_default();

        let code_key =
            stellar_xdr::curr::LedgerKey::ContractCode(stellar_xdr::curr::LedgerKeyContractCode {
                hash: stellar_xdr::curr::Hash(wasm_hash),
            })
            .to_xdr_base64(Limits::none())
            .map_err(|error| CliError::Rpc(error.to_string()))?;
        let code_result = rpc_call(
            &client,
            &args.rpc,
            "getLedgerEntries",
            json!({"keys": [code_key]}),
        )
        .await?;
        let code_entry = code_result
            .get("entries")
            .and_then(Value::as_array)
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.get("xdr"))
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::Rpc("contract WASM code not found on ledger".to_string()))?;
        let code_entry = ledger_entry(code_entry)?;
        let stellar_xdr::curr::LedgerEntryData::ContractCode(code) = &code_entry.data else {
            return Err(CliError::Rpc(
                "unexpected ledger entry for contract code".to_string(),
            ));
        };
        let wasm_size = code.code.len() as u64;

        let schema = storage_schema::for_contract(&args.contract);
        let expected_keys: Vec<&str> = schema
            .map(|schema| schema.required_keys().collect())
            .unwrap_or_default();
        let missing: Vec<&str> = expected_keys
            .iter()
            .copied()
            .filter(|key| !onchain_keys.iter().any(|onchain| onchain == key))
            .collect();
        let budget = size_budget(&args.contract);
        let mut details = Vec::new();
        if schema.is_none() {
            details.push(format!("no local StorageSchema for '{}'", args.contract));
        }
        if !missing.is_empty() {
            details.push(format!("missing storage keys: {}", missing.join(", ")));
        }
        if wasm_size > budget {
            details.push(format!(
                "WASM size {wasm_size} exceeds budget {budget} by {} bytes",
                wasm_size - budget
            ));
        }
        let compatible = details.is_empty();
        let report = json!({
            "contract": args.contract,
            "contract_id": args.contract_id,
            "status": if compatible { "compatible" } else { "mismatch" },
            "wasm_hash": hex::encode(wasm_hash),
            "wasm_size_bytes": wasm_size,
            "budget_bytes": budget,
            "expected_storage_keys": expected_keys,
            "live_storage_keys": onchain_keys,
            "missing_storage_keys": missing,
            "details": details,
        });
        writeln!(output, "{}", serde_json::to_string_pretty(&report).unwrap())
            .map_err(|error| CliError::PromptIo { source: error })?;

        if compatible {
            Ok(())
        } else {
            Err(CliError::UpgradeMismatch {
                contract: args.contract.clone(),
                details,
            })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_budget_uses_repo_file() {
        assert_eq!(size_budget("asset-token"), 65_536);
        assert_eq!(size_budget("unknown-contract"), 65_536);
    }

    #[test]
    fn schema_keys_are_available_to_the_cli() {
        let schema = storage_schema::for_contract("compliance").unwrap();
        assert!(schema.required_keys().any(|key| key == "paused"));
    }
}
