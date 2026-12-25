use crate::capability::DEFAULT_HELD_OUT_PREFIX;
use crate::contract::FindingSeverity;
use crate::policy::governance::{
    BudgetPolicy, DeliveryPolicy, GcPolicy, GoalPolicy, PackAxiomPolicy, SourcesPolicy,
    WorkflowPolicy,
};
use crate::policy::radar::{CargoBoundaryRule, EntrypointLimitRule, RadarPolicy};
use crate::policy::topology::{TopologyPolicy, TopologyRule};
use crate::policy::{POLICY_SCHEMA_VERSION, WorkspacePolicy};

impl WorkspacePolicy {
    /// Completely repo-agnostic neutral default policy (ZERO project-specific assumptions).
    pub fn neutral_default() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            project_name: "workspace".to_string(),
            ecosystem: "rust".to_string(),
            sources: SourcesPolicy::default(),
            topology: TopologyPolicy::default(),
            radar: RadarPolicy::default(),
            verification_gates: Vec::new(),
            budgets: BudgetPolicy::default(),
            workflow: WorkflowPolicy::default(),
            delivery: DeliveryPolicy::default(),
            gc: GcPolicy::default(),
            goal: GoalPolicy::default(),
            pack_axioms: PackAxiomPolicy::default(),
        }
    }

    /// Project-agnostic starter policy for a multi-tier Rust workspace (`shared` / `backend` / `ui` / `glue`).
    ///
    /// Contains ZERO repository-specific crate names; concrete repo rules live exclusively in `<repo>/.orca/policy.toml`.
    pub fn rust_multi_tier_starter(project_name: impl Into<String>) -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            project_name: project_name.into(),
            ecosystem: "rust".to_string(),
            sources: SourcesPolicy::default(),
            workflow: WorkflowPolicy::default(),
            delivery: DeliveryPolicy::default(),
            gc: GcPolicy::default(),
            goal: GoalPolicy::default(),
            topology: TopologyPolicy {
                default_tier: "backend".to_string(),
                default_owner: "backend".to_string(),
                rules: vec![
                    TopologyRule {
                        crate_patterns: vec![
                            "*-ui".to_string(),
                            "*-ui-kit".to_string(),
                            "*-workspace".to_string(),
                        ],
                        path_patterns: vec![
                            "crates/*-ui/**".to_string(),
                            "crates/*-workspace/**".to_string(),
                        ],
                        tier_tag: "ui".to_string(),
                        owner_role: "frontend".to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                    TopologyRule {
                        crate_patterns: vec!["*-app".to_string()],
                        path_patterns: vec!["crates/*-app/**".to_string()],
                        tier_tag: "glue".to_string(),
                        owner_role: "core".to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                    TopologyRule {
                        crate_patterns: vec![
                            "*-core".to_string(),
                            "*-protocol".to_string(),
                            "*-types".to_string(),
                            "root".to_string(),
                        ],
                        path_patterns: vec![
                            "Cargo.toml".to_string(),
                            "docs/**".to_string(),
                            "AGENTS.md".to_string(),
                        ],
                        tier_tag: "shared".to_string(),
                        owner_role: "core".to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                ],
                held_out_prefixes: vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
            },
            radar: RadarPolicy {
                critical_rt_paths: vec!["**/src/rt/**".to_string(), "**/rt/**".to_string()],
                entrypoint_limits: vec![EntrypointLimitRule {
                    path_pattern: "crates/*-app/src/main.rs".to_string(),
                    max_lines: 150,
                    severity: FindingSeverity::P1,
                    reason: "thin binary glue entrypoint must stay concise with zero business logic"
                        .to_string(),
                    provenance: Some("starter:rust-multi-tier".to_string()),
                }],
                forbidden_imports: Vec::new(),
                cargo_boundaries: vec![
                    CargoBoundaryRule {
                        rule_id: "RADAR-DAG-UI-NO-BACKEND".to_string(),
                        from_tiers: vec!["ui".to_string()],
                        forbidden_crates: Vec::new(),
                        forbidden_tiers: vec!["backend".to_string()],
                        severity: FindingSeverity::P0,
                        reason: "UI tier must communicate with backend exclusively through shared protocol traits/DTOs"
                            .to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                    CargoBoundaryRule {
                        rule_id: "RADAR-DAG-BACKEND-NO-UI".to_string(),
                        from_tiers: vec!["backend".to_string(), "shared".to_string()],
                        forbidden_crates: Vec::new(),
                        forbidden_tiers: vec!["ui".to_string()],
                        severity: FindingSeverity::P0,
                        reason: "Backend and shared tiers must remain strictly decoupled from UI crates"
                            .to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                ],
                check_prod_panics: true,
                check_hardcoded_secrets: true,
                check_wildcard_arms: true,
            },
            verification_gates: Vec::new(),
            budgets: BudgetPolicy::default(),
            pack_axioms: PackAxiomPolicy {
                required_roles: vec![
                    "lead".to_string(),
                    "core".to_string(),
                    "backend".to_string(),
                    "frontend".to_string(),
                    "audit".to_string(),
                    "ops".to_string(),
                ],
                ..PackAxiomPolicy::default()
            },
        }
    }
}
