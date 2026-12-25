pub mod admission;
pub mod airlock;
pub mod formal;
pub mod oracles;
pub mod planner;
pub mod policy_compiler;
pub mod policy_reconcile;
pub mod radar;
pub mod reducer;
pub mod runner;
pub mod sharder;

pub use admission::{
    mint_assurance_receipt, mint_in_toto_link, verify_assurance_receipt, verify_in_toto_chain,
};
pub use airlock::{AirlockVerifyReport, AirlockVerifyRequest, verify_external_worktree};
pub use formal::{
    FormalTargetSpec, FormalToolKind, FormalVerificationReport, FormalVerificationStatus,
    generate_kani_harness_template, run_selective_tier_c,
};
pub use oracles::{TierToolProbe, probe_advanced_oracle_tools, run_diff_scoped_mutation_test};
pub use planner::{build_audit_execution_plan, check_rfc_seams};
pub use policy_compiler::{
    CompiledPolicyBundle, SecurityDowngradeFinding, assess_policy_readiness,
    compile_spec_ir_to_policy, detect_security_downgrades, render_canonical_spec_markdown,
    render_policy_dossier_markdown,
};
pub use policy_reconcile::{
    build_policy_lockfile, check_policy_drift, reconcile_policy_against_rust_facts,
};
pub use radar::{scan_cargo_dag_boundaries, scan_source, scan_workspace_paths};
pub use reducer::reduce_audit_verdicts;
pub use runner::DetachedActivityRunner;
pub use sharder::{
    compute_file_risk_profile, parse_git_diff_u3, parse_unified_diff_text,
    partition_directed_audit_shards,
};

#[cfg(test)]
mod tests {
    use std::fs;

    use orca_substrate::{SandboxMode, SlotManager, TreeSnapshot};
    use orca_types::{
        AdmissionVerdict, AssumeGuarantee, AssuranceTier, FrameSpec, ObligationIR, OracleSpec,
        OrcaResult, RadarClass, RadarPolicy, StageContract,
    };
    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn receipt_binds_candidate_hash_and_rejects_stale_or_tampered() -> OrcaResult<()> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        let state = temp.path().join("state");
        fs::create_dir_all(repo.join("crates/a/src"))?;
        fs::write(repo.join("crates/a/src/lib.rs"), "pub fn v() -> u32 { 1 }\n")?;

        let manager = SlotManager::new(&state)?;
        let slot = manager.provision_slot("slot-v", &repo)?;
        fs::write(
            slot.slot_root.join("crates/a/src/lib.rs"),
            "pub fn v() -> u32 { 2 }\n",
        )?;

        let stage = StageContract {
            stage_id: "stage-a".into(),
            wave_index: 0,
            crate_name: "a".into(),
            objective: "update v".into(),
            frame: FrameSpec::new(
                vec!["crates/a".into()],
                vec!["crates/a".into()],
                vec!["Cargo.lock".into()],
                vec!["held_out_tests".into()],
            )?,
            assume_guarantee: AssumeGuarantee {
                assumes: vec![],
                guarantees: vec!["v returns 2".into()],
            },
            obligations: vec![ObligationIR {
                obligation_id: "obl-pass".into(),
                description: "echo ok".into(),
                oracle_id: "orc-ok".into(),
                required: true,
            }],
            oracles: vec![OracleSpec {
                oracle_id: "orc-ok".into(),
                command: vec!["sh".into(), "-c".into(), "echo ok".into()],
                timeout_secs: 10,
                is_held_out: false,
            }],
            tier: AssuranceTier::Tier1Fast,
        };

        let runner = DetachedActivityRunner::new(SandboxMode::TransactionalAirlock, true);
        let (ev, tier) = runner
            .run_oracle(
                &slot,
                &stage.oracles[0],
                &stage.frame.write_footprint,
                &stage.frame.held_out_oracle_prefixes,
            )
            .await?;

        let receipt = mint_assurance_receipt(
            "rcpt-1".into(),
            "run-1".into(),
            "task-1".into(),
            &stage,
            "contract-hash-1".into(),
            &slot,
            tier,
            vec![ev],
        )?;
        assert_eq!(receipt.verdict, AdmissionVerdict::Admitted);

        let live_hash = TreeSnapshot::capture(&slot.slot_root)?.tree_hash();
        assert_eq!(
            verify_assurance_receipt(&receipt, &stage, "contract-hash-1", &live_hash),
            AdmissionVerdict::Admitted
        );

        // Mutating slot after minting invalidates candidate_tree_hash (anti-TOCTOU).
        fs::write(
            slot.slot_root.join("crates/a/src/lib.rs"),
            "pub fn v() -> u32 { 999 }\n",
        )?;
        let mutated_hash = TreeSnapshot::capture(&slot.slot_root)?.tree_hash();
        assert_eq!(
            verify_assurance_receipt(&receipt, &stage, "contract-hash-1", &mutated_hash),
            AdmissionVerdict::RejectedStaleCandidate
        );

        // Tampering receipt digest is immediately detected.
        let mut tampered = receipt.clone();
        tampered.touched_files.clear();
        assert_eq!(
            verify_assurance_receipt(&tampered, &stage, "contract-hash-1", &live_hash),
            AdmissionVerdict::RejectedReceiptTampered
        );
        Ok(())
    }

    #[test]
    fn radar_catches_p0_unsafe_rt_and_ignores_cfg_test() {
        let src = r#"
pub fn bad_rt() {
    let val = Some(1).unwrap();
    let _ = in_use.fetch_add(1, Ordering::AcqRel);
    unsafe { std::ptr::write_bytes(raw_ptr, 0, 1); }
    let _ = Box::new(val);
}

#[cfg(test)]
mod tests {
    #[test]
    fn allowed_unwrap_in_unit_test() {
        let _ = Some(42).unwrap();
    }
}
"#;
        let hits = scan_source("crates/demo-rt/src/rt/slot.rs", src, &RadarPolicy::default());
        assert!(hits.iter().any(|h| h.class == RadarClass::PanicInProd));
        assert!(hits.iter().any(|h| h.rule_id == "RADAR-RT-FETCH-ADD-CLAIM"));
        assert!(hits.iter().any(|h| h.rule_id == "RADAR-UNSAFE-ZERO"));
        assert!(hits.iter().any(|h| h.class == RadarClass::BlockingInAsyncOrRt));
        assert!(!hits.iter().any(|h| h.line >= 10));
    }
}
