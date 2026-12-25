use orca_kernel::botpacks::BotPackManifest;
use orca_types::{
    AssuranceReceipt, AuditFinding, CanonicalSpecIR, ContractIR, DeliveryEvidence, GoalRunRecord,
    InTotoLink, OrcaError, OrcaResult, PolicyReconcileReport, RustWorkspaceFacts, ShardVerdict,
    WorkspacePolicy,
};
use schemars::schema_for;

/// Emits Draft 2020-12 JSON Schema (plus an optional copy-ready example) for canonical `orca-kernel` DTOs.
pub fn emit_schema(kind: &str, include_example: bool) -> OrcaResult<serde_json::Value> {
    let (schema_val, example_val) = match kind {
        "contract" => {
            let ex = ContractIR::new(
                "slice-example".to_string(),
                1,
                "0000000000000000000000000000000000000000".to_string(),
                vec![orca_types::StageContract {
                    stage_id: "stage-proto".to_string(),
                    wave_index: 0,
                    crate_name: "my-proto".to_string(),
                    objective: "Implement shared protocol DTOs".to_string(),
                    frame: orca_types::FrameSpec::new(
                        vec!["Cargo.toml".to_string(), "crates/my-proto".to_string()],
                        vec!["crates/my-proto".to_string()],
                        vec!["held_out_tests".to_string()],
                        vec!["held_out_tests".to_string()],
                    )?,
                    assume_guarantee: orca_types::AssumeGuarantee {
                        assumes: vec!["workspace compiles on repo_base_commit".to_string()],
                        guarantees: vec!["public DTOs validated via try_from".to_string()],
                    },
                    obligations: vec![orca_types::ObligationIR {
                        obligation_id: "obl-proto-test".to_string(),
                        description: "cargo test -p my-proto passes".to_string(),
                        oracle_id: "orc-proto-test".to_string(),
                        required: true,
                    }],
                    oracles: vec![orca_types::OracleSpec {
                        oracle_id: "orc-proto-test".to_string(),
                        command: vec![
                            "cargo".to_string(),
                            "test".to_string(),
                            "-p".to_string(),
                            "my-proto".to_string(),
                        ],
                        timeout_secs: 120,
                        is_held_out: false,
                    }],
                    tier: orca_types::AssuranceTier::Tier2Standard,
                }],
            )?;
            (
                serde_json::to_value(schema_for!(ContractIR))?,
                serde_json::to_value(ex)?,
            )
        }
        "verdicts" => {
            let ex = vec![ShardVerdict {
                shard_id: "audit-s1-backend".to_string(),
                owner_role: "backend".to_string(),
                findings: Vec::new(),
            }];
            (
                serde_json::to_value(schema_for!(Vec<ShardVerdict>))?,
                serde_json::to_value(ex)?,
            )
        }
        "findings" => {
            let ex = vec![AuditFinding {
                finding_id: "AUD-R1-001".to_string(),
                severity: orca_types::FindingSeverity::P0,
                stage_id: "stage-backend".to_string(),
                rel_path: "crates/my-crate/src/lib.rs".to_string(),
                symbol_hint: Some("MyStruct::process".to_string()),
                obligation_id: Some("obl-backend-test".to_string()),
                description: "Describe root cause and concrete surgical remediation".to_string(),
            }];
            (
                serde_json::to_value(schema_for!(Vec<AuditFinding>))?,
                serde_json::to_value(ex)?,
            )
        }
        "receipts" => (
            serde_json::to_value(schema_for!(Vec<InTotoLink>))?,
            serde_json::json!({
                "note": "Prefer `orca-kernel mint-receipt` to generate cryptographically linked InTotoLink chains"
            }),
        ),
        "assurance-receipt" => (
            serde_json::to_value(schema_for!(AssuranceReceipt))?,
            serde_json::json!({}),
        ),
        "role" => (
            serde_json::to_value(schema_for!(BotPackManifest))?,
            serde_json::json!({}),
        ),
        "policy" => (
            serde_json::to_value(schema_for!(WorkspacePolicy))?,
            serde_json::to_value(WorkspacePolicy::rust_multi_tier_starter("example-workspace"))?,
        ),
        "spec-ir" => (
            serde_json::to_value(schema_for!(CanonicalSpecIR))?,
            serde_json::to_value(CanonicalSpecIR::example())?,
        ),
        "delivery-evidence" => (
            serde_json::to_value(schema_for!(DeliveryEvidence))?,
            serde_json::json!({
                "run_id": "run-001",
                "title": "feat: verified milestone delivery",
                "contract_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                "receipts_chain_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                "audit_verdict": "approved",
                "p0_count": 0,
                "p1_count": 0
            }),
        ),
        "facts" => (
            serde_json::to_value(schema_for!(RustWorkspaceFacts))?,
            serde_json::json!({}),
        ),
        "reconcile" => (
            serde_json::to_value(schema_for!(PolicyReconcileReport))?,
            serde_json::json!({}),
        ),
        "goal" => (
            serde_json::to_value(schema_for!(GoalRunRecord))?,
            serde_json::json!({}),
        ),
        other => {
            return Err(OrcaError::Validation(format!(
                "unknown schema kind '{other}': expected contract|verdicts|findings|receipts|assurance-receipt|role|policy|spec-ir|delivery-evidence|facts|reconcile|goal"
            )));
        }
    };

    if include_example {
        Ok(serde_json::json!({
            "kind": kind,
            "schema": schema_val,
            "example": example_val,
        }))
    } else {
        Ok(schema_val)
    }
}

pub fn handle_schema(kind: &str, example: bool) -> OrcaResult<()> {
    let out = emit_schema(kind, example)?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
