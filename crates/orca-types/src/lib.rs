pub mod audit;
pub mod autonomy;
pub mod capability;
pub mod contract;
pub mod error;
pub mod execution;
pub mod hash;
pub mod intel;
pub mod policy;
pub mod policy_triangulation;
pub mod receipt;
pub mod spec_ir;
pub mod telemetry;
pub mod workspace;

pub use audit::{
    AuditBatchPlan, AuditExecutionPlan, AuditFileDiff, AuditShard, AuditShardKind,
    FileRiskProfile, MAX_AUDIT_SHARD_DIFF_LINES, MAX_AUDIT_SHARD_RENDERED_LINES,
    ReducedAuditReport, RfcSeamFinding, RfcSeamReport, RiskTier, ShardVerdict, ShipVerdict,
};
pub use autonomy::{
    CircuitBreakerReason, DeliveryEvidence, DeliveryResult, DeliverySagaRecord, DeliverySagaState,
    GcReport, GcTier, GoalMilestoneRecord, GoalMilestoneStatus, GoalRunRecord, GoalRunStatus,
    GoalTickAction, GoalTickOutcome, LyapunovVector, NextActionDirective, NextActionKind,
    RunFsmRecord, RunFsmState, SlotLeaseRecord, SlotLeaseStatus,
};
pub use capability::{
    AttenuationRequest, CapToken, CapabilityArchetype, DEFAULT_HELD_OUT_PREFIX, RoleKind,
    STAGE_LEASE_SCHEMA_VERSION, StageLease, ToolName, UnsignedStageLease,
};
pub use contract::{
    AssumeGuarantee, AssuranceTier, AuditFinding, ContractIR, FindingSeverity, FrameSpec,
    MAX_PUSH_CAPSULE_LINES, ObligationIR, OracleSpec, PushCapsule, StageContract,
};
pub use error::{OrcaError, OrcaResult};
pub use execution::{
    AdaptiveRtoState, BarrierPolicy, BarrierRecord, BarrierStatus, CapacityDomainState,
    ContractSchedulePlan, EventRecord, ExecutionMode, ExternalDispatchRecord,
    ExternalDispatchStatus, FaultClass, FeedbackSignal, HumanGateRecord, HumanGateStatus,
    PodCommandTemplates, PodDispatchSpec, SchedulerDomainSnapshot, SettlementOutcome, TaskRecord,
    TaskStatus, WaveDispatchBundle, WaveScheduleEntry,
};
pub use hash::{
    constant_time_eq, hex_encode, hmac_sha256_hex, normalize_rel_path, now_epoch_ms,
    path_is_within, paths_overlap, sha256_hex, sha256_parts, sha256_str,
};
pub use intel::{
    ApiChangeKind, CoverageGap, CrateFingerprint, DirectedImpactEntry, EdgeKind, InlineHit,
    NodeClass, NodeSubkind, ProvenanceTier, PublicApiChange, SemanticDiffSketch, SliceLine,
    SymbolEdge, SymbolNode, ThinSliceResult, Visibility, WildcardMatchSite, WorkspaceCrateNode,
    WorkspaceDagSnapshot,
};
pub use policy::{
    BudgetPolicy, CargoBoundaryRule, DEFAULT_REPO_POLICY_LOCK, DEFAULT_REPO_POLICY_TOML,
    DeliveryMode, DeliveryPolicy, EntrypointLimitRule, ForbiddenImportRule, GcPolicy, GoalPolicy,
    MergeStrategy, POLICY_SCHEMA_VERSION, PackAxiomPolicy, RadarPolicy, SourcesPolicy,
    TopologyPolicy, TopologyRule, WorkflowPolicy, WorkspacePolicy, estimate_tokens, glob_match,
};
pub use policy_triangulation::{
    CargoWorkspaceLintFacts, EntrypointFact, GitRemoteFact, PolicyDriftFinding, PolicyDriftReport,
    PolicyLockSummary, PolicyLockfile, PolicyReconcileReport, ReconcileItem, ReconcileQuadrant,
    RustWorkspaceFacts, SpecDocumentFact,
};
pub use receipt::{
    AdmissionVerdict, AssuranceReceipt, ConfinementTier, InTotoLink, MutationSummary,
    ObligationProof, OracleEvidence, OracleTier, OracleVisibility, ProvisionMethod, RadarClass,
    RadarFinding,
};
pub use spec_ir::{
    CanonicalSpecIR, PolicyReadinessReport, PolicyReadinessState, SPEC_IR_SCHEMA_VERSION,
    SpecConflict, SpecGovernance, SpecInvariant, SpecMeta, SpecTier, SpecVerificationGate,
    VerificationGateScope,
};
pub use telemetry::{CalibrationProfile, OtelSpan, RunScorecard, SloStatus};
pub use workspace::{
    DEFAULT_FACTS_DB_PATH, DEFAULT_KERNEL_HOME_REL, DEFAULT_LEDGER_PATH,
    DEFAULT_REPO_CANONICAL_MD, DEFAULT_REPO_SPEC_IR_TOML, DEFAULT_RUN_ID,
    DEFAULT_SCHEDULER_DOMAIN, DEFAULT_STAGE_LEASE_KEY_PATH, DEFAULT_STAGE_LEASE_PATH,
    DEFAULT_STATE_DIR, collect_rs_files, detect_secret_marker, ensure_git_info_exclude_orca,
    is_ignored_workspace_rel_path, resolve_git_common_dir, resolve_main_repo_root,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn cap_token_monotone_attenuation_enforces_narrowing() -> OrcaResult<()> {
        let mut parent_tools = BTreeSet::new();
        parent_tools.insert(ToolName::Lens);
        parent_tools.insert(ToolName::EditInFrame);
        parent_tools.insert(ToolName::Verify);

        let parent = CapToken::new(
            "tok-parent".to_string(),
            "run-1".to_string(),
            "task-parent".to_string(),
            RoleKind::Worker,
            parent_tools,
            vec!["crates/a".to_string(), "crates/b".to_string()],
            vec!["crates/a".to_string()],
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
            50,
            1024 * 1024,
            300,
            2_000_000_000_000,
            None,
        )?;

        // Valid strict narrowing succeeds.
        let mut child_tools = BTreeSet::new();
        child_tools.insert(ToolName::Lens);
        child_tools.insert(ToolName::EditInFrame);
        let child = parent.attenuate(AttenuationRequest {
            child_token_id: "tok-child".to_string(),
            child_task_id: "task-child".to_string(),
            child_role: RoleKind::Worker,
            allowed_tools: child_tools.clone(),
            read_roots: vec!["crates/a/src".to_string()],
            write_roots: vec!["crates/a/src".to_string()],
            extra_denied_read_prefixes: vec![".env".to_string()],
            max_tool_calls: 20,
            max_bytes_written: 64 * 1024,
            max_duration_secs: 120,
            expires_at_ms: 1_900_000_000_000,
        })?;
        assert_eq!(child.parent_token_hash, Some(parent.digest()));
        assert!(!child.can_read("held_out_tests/secret.rs")?);
        assert!(!child.can_read(".env")?);
        assert!(child.can_write("crates/a/src/lib.rs")?);
        assert!(!child.can_write("crates/b/src/lib.rs")?);

        // Widening write scope MUST fail.
        let widen_write = parent.attenuate(AttenuationRequest {
            child_token_id: "tok-bad-write".to_string(),
            child_task_id: "task-bad".to_string(),
            child_role: RoleKind::Worker,
            allowed_tools: child_tools.clone(),
            read_roots: vec!["crates/a".to_string()],
            write_roots: vec!["crates/b".to_string()],
            extra_denied_read_prefixes: vec![],
            max_tool_calls: 10,
            max_bytes_written: 1024,
            max_duration_secs: 60,
            expires_at_ms: 1_900_000_000_000,
        });
        assert!(widen_write.is_err());

        // Widening tool budget MUST fail.
        let widen_budget = parent.attenuate(AttenuationRequest {
            child_token_id: "tok-bad-budget".to_string(),
            child_task_id: "task-bad".to_string(),
            child_role: RoleKind::Worker,
            allowed_tools: child_tools,
            read_roots: vec!["crates/a".to_string()],
            write_roots: vec!["crates/a".to_string()],
            extra_denied_read_prefixes: vec![],
            max_tool_calls: 51,
            max_bytes_written: 1024,
            max_duration_secs: 60,
            expires_at_ms: 1_900_000_000_000,
        });
        assert!(widen_budget.is_err());

        Ok(())
    }

    #[test]
    fn frame_spec_rejects_write_forbidden_overlap_and_traversal() {
        let overlap = FrameSpec::new(
            vec!["crates/a".to_string()],
            vec!["crates/a/src".to_string()],
            vec!["crates/a".to_string()],
            vec!["held_out_tests".to_string()],
        );
        assert!(overlap.is_err());

        let traversal = normalize_rel_path("../etc/passwd");
        assert!(traversal.is_err());
    }
}
