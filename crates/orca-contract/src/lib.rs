pub mod capsule;
pub mod compiler;
pub mod dispatch;
pub mod quotient;
pub mod validator;

pub use capsule::{project_push_capsule, project_push_capsule_with_policy};
pub use compiler::compile_contract_from_dag;
pub use dispatch::{compile_pod_dispatch_spec, compile_wave_dispatch_bundle};
pub use quotient::compile_quotient_fix_contract;
pub use validator::{
    ContractValidationReport, validate_contract_ir, verify_wave_frame_disjointness,
};

#[cfg(test)]
mod tests {
    use orca_types::{
        AssumeGuarantee, AssuranceTier, AuditFinding, ContractIR, FindingSeverity, FrameSpec,
        ObligationIR, OracleSpec, OrcaResult, StageContract,
    };

    use super::*;

    fn mk_stage(id: &str, wave: u32, crate_name: &str, write: &str) -> OrcaResult<StageContract> {
        Ok(StageContract {
            stage_id: id.into(),
            wave_index: wave,
            crate_name: crate_name.into(),
            objective: "implement feature".into(),
            frame: FrameSpec::new(
                vec!["docs".into()],
                vec![write.into()],
                vec!["Cargo.lock".into()],
                vec!["held_out_tests".into()],
            )?,
            assume_guarantee: AssumeGuarantee {
                assumes: vec!["clean base".into()],
                guarantees: vec!["unit tests pass".into()],
            },
            obligations: vec![ObligationIR {
                obligation_id: "obl-1".into(),
                description: "check compiles".into(),
                oracle_id: "orc-1".into(),
                required: true,
            }],
            oracles: vec![OracleSpec {
                oracle_id: "orc-1".into(),
                command: vec!["true".into()],
                timeout_secs: 30,
                is_held_out: false,
            }],
            tier: AssuranceTier::Tier1Fast,
        })
    }

    #[test]
    fn frame_validator_accepts_disjoint_and_rejects_overlapping_wave() -> OrcaResult<()> {
        let s1 = mk_stage("s1", 0, "crate-a", "crates/a")?;
        let s2 = mk_stage("s2", 0, "crate-b", "crates/b")?;
        let ok_contract = ContractIR::new("c-ok".into(), 1, "abc123".into(), vec![s1.clone(), s2])?;
        let report = validate_contract_ir(&ok_contract, None)?;
        assert_eq!(report.stage_count, 2);

        let overlap = mk_stage("s3", 0, "crate-a-sub", "crates/a/src")?;
        let bad_contract = ContractIR::new("c-bad".into(), 1, "abc123".into(), vec![s1, overlap])?;
        assert!(validate_contract_ir(&bad_contract, None).is_err());
        Ok(())
    }

    #[test]
    fn quotient_fix_narrows_write_footprint_and_drops_passed_stages() -> OrcaResult<()> {
        let s1 = mk_stage("s1", 0, "crate-a", "crates/a")?;
        let s2 = mk_stage("s2", 0, "crate-b", "crates/b")?;
        let contract = ContractIR::new("slice-10".into(), 1, "abc123".into(), vec![s1, s2])?;

        let findings = vec![AuditFinding {
            finding_id: "F-01".into(),
            severity: FindingSeverity::P0,
            stage_id: "s1".into(),
            rel_path: "crates/a/src/rt.rs".into(),
            symbol_hint: Some("Engine::process".into()),
            obligation_id: Some("OBL-RT-01".into()),
            description: "Avoid allocation in audio callback".into(),
        }];

        let fix = compile_quotient_fix_contract(&contract, &findings, 2)?;
        assert_eq!(fix.stages.len(), 1);
        assert_eq!(fix.stages[0].stage_id, "s1.fix-r2");
        assert_eq!(
            fix.stages[0].frame.write_footprint,
            vec!["crates/a/src/rt.rs".to_string()]
        );

        // Finding outside original write_footprint MUST be rejected!
        let rogue_finding = vec![AuditFinding {
            finding_id: "F-BAD".into(),
            severity: FindingSeverity::P0,
            stage_id: "s1".into(),
            rel_path: "crates/b/src/lib.rs".into(),
            symbol_hint: None,
            obligation_id: None,
            description: "Escape attempt".into(),
        }];
        assert!(compile_quotient_fix_contract(&contract, &rogue_finding, 2).is_err());
        Ok(())
    }
}
