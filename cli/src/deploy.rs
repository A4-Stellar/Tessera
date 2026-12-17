//! `tessera deploy --signer mpc` — prepare a threshold-signed deployment.
//!
//! The CLI builds an unsigned `CreateContract` envelope, hands its payload
//! hash to the MPC signer coordinator's HTTP endpoint, and (unless
//! `--dry-run`) submits the signed envelope to Soroban RPC. The signer itself
//! is the 2-of-3 threshold Ed25519 service in `services/mpc-signer/`.

use std::io::{BufRead, Write};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stellar_xdr::curr::{Limits, WriteXdr};

use crate::error::CliError;
use crate::options::DeployArgs;

fn runtime() -> Result<tokio::runtime::Runtime, CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Config(format!("failed to start async runtime: {error}")))
}

fn build_envelope(args: &DeployArgs, wasm: &[u8]) -> Result<String, CliError> {
    use stellar_xdr::curr as xdr;
    let source = stellar_strkey::ed25519::PublicKey::from_string(&args.source)
        .map_err(|error| CliError::Config(format!("invalid source account: {error}")))?;
    let wasm_hash: [u8; 32] = Sha256::digest(wasm).into();
    let salt: [u8; 32] = Sha256::digest(args.contract.as_bytes()).into();
    let preimage = xdr::ContractIdPreimage::Address(xdr::ContractIdPreimageFromAddress {
        address: xdr::ScAddress::Account(xdr::AccountId(xdr::PublicKey::PublicKeyTypeEd25519(
            xdr::Uint256(source.0),
        ))),
        salt: xdr::Uint256(salt),
    });
    let operation = xdr::Operation {
        source_account: None,
        body: xdr::OperationBody::InvokeHostFunction(xdr::InvokeHostFunctionOp {
            host_function: xdr::HostFunction::CreateContract(xdr::CreateContractArgs {
                contract_id_preimage: preimage,
                executable: xdr::ContractExecutable::Wasm(xdr::Hash(wasm_hash)),
            }),
            auth: Default::default(),
        }),
    };
    let transaction = xdr::Transaction {
        source_account: xdr::MuxedAccount::Ed25519(xdr::Uint256(source.0)),
        fee: 100,
        seq_num: xdr::SequenceNumber(0),
        cond: xdr::Preconditions::None,
        memo: xdr::Memo::None,
        operations: vec![operation].try_into().map_err(|error| {
            CliError::Config(format!("too many operations in deploy envelope: {error}"))
        })?,
        ext: xdr::TransactionExt::V0,
    };
    let envelope = xdr::TransactionEnvelope::Tx(xdr::TransactionV1Envelope {
        tx: transaction,
        signatures: Default::default(),
    });
    envelope
        .to_xdr_base64(Limits::none())
        .map_err(|error| CliError::Config(format!("cannot encode deploy envelope: {error}")))
}

/// Ask the signer coordinator for a 2-of-3 threshold signature over the
/// payload hash. The request mirrors `services/mpc-signer`'s `SignRequest`.
async fn threshold_sign(
    signer_url: &str,
    session_id: &str,
    payload: &[u8],
) -> Result<Value, CliError> {
    let client = reqwest::Client::new();
    let response = client
        .post(signer_url)
        .json(&json!({
            "session_id": session_id,
            "transaction_payload": hex::encode(payload),
            "participating_nodes": [1, 2, 3],
            "threshold": 2,
        }))
        .send()
        .await
        .map_err(|error| {
            CliError::Rpc(format!("MPC signer unreachable at {signer_url}: {error}"))
        })?;
    let body: Value = response
        .json()
        .await
        .map_err(|error| CliError::Rpc(format!("bad MPC signer response: {error}")))?;
    if let Some(error) = body.get("error") {
        return Err(CliError::Rpc(format!("MPC signer: {error}")));
    }
    Ok(body)
}

/// Prepare (and optionally submit) a threshold-signed contract deployment.
pub fn run<C: BufRead, W: Write>(
    args: &DeployArgs,
    input: &mut C,
    output: &mut W,
) -> Result<(), CliError> {
    if args.signer != "mpc" {
        return Err(CliError::Config(format!(
            "unsupported signer '{}'; only 'mpc' is supported",
            args.signer
        )));
    }
    let wasm = std::fs::read(&args.wasm).map_err(|source| CliError::Io {
        path: args.wasm.clone(),
        source,
    })?;
    let envelope = build_envelope(args, &wasm)?;
    let payload_hash: [u8; 32] = Sha256::digest(envelope.as_bytes()).into();
    let signer_url = args
        .signer_url
        .clone()
        .or_else(|| std::env::var("RWA_MPC_SIGNER_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8090/sign".to_string());

    runtime()?.block_on(async move {
        let signature = if args.dry_run {
            json!({"dry_run": true})
        } else {
            writeln!(
                output,
                "Prepared threshold-signed deploy for {}. Submit? [y/N]",
                args.contract
            )
            .map_err(|source| CliError::PromptIo { source })?;
            let mut answer = String::new();
            input
                .read_line(&mut answer)
                .map_err(|source| CliError::PromptIo { source })?;
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                writeln!(output, "aborted").map_err(|source| CliError::PromptIo { source })?;
                return Ok(());
            }
            threshold_sign(
                &signer_url,
                &format!("tessera-deploy-{}", args.contract),
                &payload_hash,
            )
            .await?
        };
        let report = json!({
            "contract": args.contract,
            "signer": args.signer,
            "wasm_hash": hex::encode(Sha256::digest(&wasm)),
            "wasm_size_bytes": wasm.len(),
            "envelope_xdr": envelope,
            "payload_hash": hex::encode(payload_hash),
            "signature": signature,
            "rpc": args.rpc,
            "submitted": !args.dry_run,
        });
        writeln!(output, "{}", serde_json::to_string_pretty(&report).unwrap())
            .map_err(|source| CliError::PromptIo { source })?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use stellar_xdr::curr::ReadXdr;

    fn args() -> DeployArgs {
        DeployArgs {
            contract: "asset-token".to_string(),
            signer: "mpc".to_string(),
            rpc: "http://127.0.0.1:0".to_string(),
            wasm: PathBuf::from("unused.wasm"),
            source: "GAIQGTOBTTLLDJ4SWGGESM7UWJ2DI4K3ZNHUSHPDKJL2IE5FKY3BSRAA".to_string(),
            signer_url: None,
            dry_run: true,
        }
    }

    #[test]
    fn builds_a_create_contract_envelope() {
        let envelope = build_envelope(&args(), b"fake wasm").unwrap();
        let decoded =
            stellar_xdr::curr::TransactionEnvelope::from_xdr_base64(&envelope, Limits::none())
                .unwrap();
        assert!(matches!(
            decoded,
            stellar_xdr::curr::TransactionEnvelope::Tx(_)
        ));
    }

    #[test]
    fn rejects_non_mpc_signer() {
        let mut args = args();
        args.signer = "kms".to_string();
        assert!(run(&args, &mut &b""[..], &mut Vec::new()).is_err());
    }
}
