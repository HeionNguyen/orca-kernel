use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::capability::DEFAULT_HELD_OUT_PREFIX;
use crate::contract::FindingSeverity;
use crate::error::{OrcaError, OrcaResult};
use crate::policy::DeliveryMode;
use crate::policy_triangulation::PolicyDriftFinding;

/// Canonical schema version for `.orca/spec.ir.toml`.
pub const SPEC_IR_SCHEMA_VERSION: u32 = 1;

/// Execution scope at which a repository verification gate runs inside the TCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerificationGateScope {
    /// Runs inside the TCB Airlock CoW Slot on every verified stage.
    Stage,
    /// Runs after integrating a wave of stages.
    Wave,
    /// Runs as a pre-delivery gate prior to branch push / PR creation.
    PreDelivery,
}

/// Declarative executable verification gate (e.g. `./scripts/repo-gate.sh`) compiled into
/// `.orca/policy.toml` and executed inside the TCB Airlock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecVerificationGate {
    pub id: String,
    pub command: Vec<String>,
    #[serde(default = "default_gate_scope")]
    pub scope: VerificationGateScope,
    #[serde(default = "default_gate_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Project identity and raw normative document pointers for `.orca/spec.ir.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecMeta {
    pub project_name: String,
    #[serde(default = "default_ecosystem")]
    pub ecosystem: String,
    /// Raw repository documentation/scripts normalized into this Spec IR (e.g. `AGENTS.md`, `scripts/repo-gate.sh`).
    #[serde(default)]
    pub raw_sources: Vec<String>,
}

/// Single architectural tier declaration (Single Source of Truth lowered into topology + DAG + CST rules).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecTier {
    pub id: String,
    pub owner_role: String,
    #[serde(default)]
    pub crates: Vec<String>,
    #[serde(default)]
    pub crate_patterns: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub allowed_internal_tiers: Vec<String>,
    #[serde(default)]
    pub forbidden_external_crates: Vec<String>,
    #[serde(default)]
    pub forbidden_internal_tiers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Declarative structural / real-time / CST invariant lowered into `policy.radar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpecInvariant {
    EntrypointLimit {
        id: String,
        path_pattern: String,
        max_lines: usize,
        #[serde(default = "default_p1")]
        severity: FindingSeverity,
        #[serde(default)]
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<String>,
    },
    RealtimeZone {
        id: String,
        path_patterns: Vec<String>,
        #[serde(default)]
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<String>,
    },
    CstRule {
        id: String,
        path_patterns: Vec<String>,
        forbidden_prefixes: Vec<String>,
        #[serde(default = "default_p0")]
        severity: FindingSeverity,
        #[serde(default)]
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<String>,
    },
}

/// Governance and safety floor configuration in `.orca/spec.ir.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecGovernance {
    #[serde(default = "default_protected_branches")]
    pub protected_branches: Vec<String>,
    #[serde(default = "default_delivery_mode")]
    pub delivery_mode: DeliveryMode,
    #[serde(default = "default_true")]
    pub require_human_gate: bool,
    #[serde(default = "default_required_roles")]
    pub required_roles: Vec<String>,
    #[serde(default = "default_held_out_prefixes")]
    pub held_out_prefixes: Vec<String>,
    #[serde(default = "default_true")]
    pub enforce_clark_wilson_sod: bool,
    #[serde(default = "default_true")]
    pub enforce_oracle_secrecy: bool,
    #[serde(default = "default_true")]
    pub enforce_irreversible_human_gate: bool,
    #[serde(default = "default_true")]
    pub enforce_domain_tier_disjointness: bool,
    #[serde(default = "default_true")]
    pub enforce_surface_completeness: bool,
}

impl Default for SpecGovernance {
    fn default() -> Self {
        Self {
            protected_branches: default_protected_branches(),
            delivery_mode: default_delivery_mode(),
            require_human_gate: true,
            required_roles: default_required_roles(),
            held_out_prefixes: default_held_out_prefixes(),
            enforce_clark_wilson_sod: true,
            enforce_oracle_secrecy: true,
            enforce_irreversible_human_gate: true,
            enforce_domain_tier_disjointness: true,
            enforce_surface_completeness: true,
        }
    }
}

/// Contradiction discovered between raw normative documents and/or workspace reality, surfaced in the
/// 1-page Policy Dossier for human arbitration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecConflict {
    pub id: String,
    #[serde(default = "default_p1")]
    pub severity: FindingSeverity,
    #[serde(default)]
    pub sources: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub proposed_resolution: String,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
struct RawCanonicalSpecIR {
    #[serde(default = "default_spec_ir_schema_version")]
    schema_version: u32,
    meta: SpecMeta,
    #[serde(default)]
    tiers: Vec<SpecTier>,
    #[serde(default)]
    invariants: Vec<SpecInvariant>,
    #[serde(default)]
    verification_gates: Vec<SpecVerificationGate>,
    #[serde(default)]
    governance: SpecGovernance,
    #[serde(default)]
    conflicts: Vec<SpecConflict>,
}

/// Formal Canonical Spec IR (`.orca/spec.ir.toml`) — Single Source of Truth deterministically
/// compiled by the TCB (0 LLM) into `.orca/policy.toml`, `.orca/SPEC-CANONICAL.md`, and
/// `.orca/state/policy-dossier.md`.
///
/// Structural DTO invariants are validated via `#[serde(try_from = "RawCanonicalSpecIR")]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawCanonicalSpecIR")]
pub struct CanonicalSpecIR {
    pub schema_version: u32,
    pub meta: SpecMeta,
    #[serde(default)]
    pub tiers: Vec<SpecTier>,
    #[serde(default)]
    pub invariants: Vec<SpecInvariant>,
    #[serde(default)]
    pub verification_gates: Vec<SpecVerificationGate>,
    #[serde(default)]
    pub governance: SpecGovernance,
    #[serde(default)]
    pub conflicts: Vec<SpecConflict>,
}

impl TryFrom<RawCanonicalSpecIR> for CanonicalSpecIR {
    type Error = OrcaError;

    fn try_from(raw: RawCanonicalSpecIR) -> Result<Self, Self::Error> {
        if raw.schema_version != SPEC_IR_SCHEMA_VERSION {
            return Err(OrcaError::Validation(format!(
                "spec.ir schema_version must be {SPEC_IR_SCHEMA_VERSION}, got {}",
                raw.schema_version
            )));
        }
        if raw.meta.project_name.trim().is_empty() {
            return Err(OrcaError::Validation(
                "spec.ir meta.project_name must be non-empty".to_string(),
            ));
        }
        if raw.meta.ecosystem.trim().is_empty() {
            return Err(OrcaError::Validation(
                "spec.ir meta.ecosystem must be non-empty".to_string(),
            ));
        }

        let mut seen_tiers = BTreeSet::new();
        for tier in &raw.tiers {
            if tier.id.trim().is_empty() {
                return Err(OrcaError::Validation(
                    "spec.ir tier id must be non-empty".to_string(),
                ));
            }
            if !seen_tiers.insert(tier.id.clone()) {
                return Err(OrcaError::Validation(format!(
                    "spec.ir duplicate tier id '{}'",
                    tier.id
                )));
            }
            if tier.owner_role.trim().is_empty() {
                return Err(OrcaError::Validation(format!(
                    "spec.ir tier '{}' owner_role must be non-empty",
                    tier.id
                )));
            }
            if tier.crates.is_empty() && tier.crate_patterns.is_empty() && tier.paths.is_empty() {
                return Err(OrcaError::Validation(format!(
                    "spec.ir tier '{}' must specify at least one crate, crate_pattern, or path",
                    tier.id
                )));
            }
        }

        let mut seen_invariants = BTreeSet::new();
        for inv in &raw.invariants {
            let id = match inv {
                SpecInvariant::EntrypointLimit {
                    id,
                    path_pattern,
                    max_lines,
                    ..
                } => {
                    if path_pattern.trim().is_empty() || *max_lines == 0 {
                        return Err(OrcaError::Validation(format!(
                            "spec.ir entrypoint_limit invariant '{id}' requires non-empty path_pattern and max_lines > 0"
                        )));
                    }
                    id
                }
                SpecInvariant::RealtimeZone {
                    id, path_patterns, ..
                } => {
                    if path_patterns.is_empty() {
                        return Err(OrcaError::Validation(format!(
                            "spec.ir realtime_zone invariant '{id}' requires at least one path_pattern"
                        )));
                    }
                    id
                }
                SpecInvariant::CstRule {
                    id,
                    path_patterns,
                    forbidden_prefixes,
                    ..
                } => {
                    if path_patterns.is_empty() || forbidden_prefixes.is_empty() {
                        return Err(OrcaError::Validation(format!(
                            "spec.ir cst_rule invariant '{id}' requires non-empty path_patterns and forbidden_prefixes"
                        )));
                    }
                    id
                }
            };
            if id.trim().is_empty() {
                return Err(OrcaError::Validation(
                    "spec.ir invariant id must be non-empty".to_string(),
                ));
            }
            if !seen_invariants.insert(id.clone()) {
                return Err(OrcaError::Validation(format!(
                    "spec.ir duplicate invariant id '{id}'"
                )));
            }
        }

        let mut seen_gates = BTreeSet::new();
        for gate in &raw.verification_gates {
            if gate.id.trim().is_empty() {
                return Err(OrcaError::Validation(
                    "spec.ir verification_gate id must be non-empty".to_string(),
                ));
            }
            if !seen_gates.insert(gate.id.clone()) {
                return Err(OrcaError::Validation(format!(
                    "spec.ir duplicate verification_gate id '{}'",
                    gate.id
                )));
            }
            if gate.command.is_empty() || gate.command.iter().all(|c| c.trim().is_empty()) {
                return Err(OrcaError::Validation(format!(
                    "spec.ir verification_gate '{}' command must be non-empty",
                    gate.id
                )));
            }
            if gate.timeout_secs == 0 {
                return Err(OrcaError::Validation(format!(
                    "spec.ir verification_gate '{}' timeout_secs must be > 0",
                    gate.id
                )));
            }
        }

        for conflict in &raw.conflicts {
            if conflict.id.trim().is_empty() || conflict.summary.trim().is_empty() {
                return Err(OrcaError::Validation(
                    "spec.ir conflict id and summary must be non-empty".to_string(),
                ));
            }
        }

        Ok(Self {
            schema_version: raw.schema_version,
            meta: raw.meta,
            tiers: raw.tiers,
            invariants: raw.invariants,
            verification_gates: raw.verification_gates,
            governance: raw.governance,
            conflicts: raw.conflicts,
        })
    }
}

impl CanonicalSpecIR {
    /// Parses and validates a `CanonicalSpecIR` from TOML text.
    pub fn from_toml_str(raw: &str) -> OrcaResult<Self> {
        toml::from_str(raw)
            .map_err(|e| OrcaError::Validation(format!("failed to parse CanonicalSpecIR TOML: {e}")))
    }

    /// Loads and validates a `CanonicalSpecIR` from disk.
    pub fn load_from_path(path: &Path) -> OrcaResult<Self> {
        if !path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "CanonicalSpecIR file does not exist: {}",
                path.display()
            )));
        }
        let raw = fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| {
            OrcaError::Validation(format!(
                "failed to parse CanonicalSpecIR {}: {e}",
                path.display()
            ))
        })
    }

    /// Serializes this `CanonicalSpecIR` into canonical TOML.
    pub fn to_toml_string(&self) -> OrcaResult<String> {
        toml::to_string_pretty(self)
            .map_err(|e| OrcaError::Internal(format!("failed to serialize CanonicalSpecIR: {e}")))
    }

    /// Returns a project-agnostic copy-ready example `CanonicalSpecIR` for schema documentation.
    pub fn example() -> Self {
        Self {
            schema_version: SPEC_IR_SCHEMA_VERSION,
            meta: SpecMeta {
                project_name: "example-workspace".to_string(),
                ecosystem: "rust".to_string(),
                raw_sources: vec![
                    "AGENTS.md".to_string(),
                    "docs/ARCHITECTURE.md".to_string(),
                    "scripts/repo-gate.sh".to_string(),
                ],
            },
            tiers: vec![
                SpecTier {
                    id: "shared".to_string(),
                    owner_role: "core".to_string(),
                    crates: vec!["example-core".to_string(), "example-protocol".to_string()],
                    crate_patterns: vec!["*-core".to_string(), "*-protocol".to_string()],
                    paths: vec!["Cargo.toml".to_string(), "AGENTS.md".to_string()],
                    allowed_internal_tiers: vec!["shared".to_string()],
                    forbidden_external_crates: vec!["tokio".to_string()],
                    forbidden_internal_tiers: vec!["backend".to_string(), "ui".to_string()],
                    provenance: Some("AGENTS.md#section-1".to_string()),
                },
                SpecTier {
                    id: "backend".to_string(),
                    owner_role: "backend".to_string(),
                    crates: vec!["example-engine".to_string()],
                    crate_patterns: vec!["*-engine".to_string()],
                    paths: vec!["crates/*-engine/**".to_string()],
                    allowed_internal_tiers: vec!["shared".to_string(), "backend".to_string()],
                    forbidden_external_crates: vec!["example-gui".to_string()],
                    forbidden_internal_tiers: vec!["ui".to_string()],
                    provenance: Some("AGENTS.md#section-1".to_string()),
                },
                SpecTier {
                    id: "ui".to_string(),
                    owner_role: "frontend".to_string(),
                    crates: vec!["example-ui".to_string()],
                    crate_patterns: vec!["*-ui".to_string()],
                    paths: vec!["crates/*-ui/**".to_string()],
                    allowed_internal_tiers: vec!["shared".to_string(), "ui".to_string()],
                    forbidden_external_crates: vec!["example-db".to_string()],
                    forbidden_internal_tiers: vec!["backend".to_string()],
                    provenance: Some("AGENTS.md#section-1".to_string()),
                },
                SpecTier {
                    id: "glue".to_string(),
                    owner_role: "core".to_string(),
                    crates: vec!["example-app".to_string()],
                    crate_patterns: vec!["*-app".to_string()],
                    paths: vec!["crates/*-app/**".to_string()],
                    allowed_internal_tiers: vec![
                        "shared".to_string(),
                        "backend".to_string(),
                        "ui".to_string(),
                    ],
                    forbidden_external_crates: Vec::new(),
                    forbidden_internal_tiers: Vec::new(),
                    provenance: Some("AGENTS.md#section-1".to_string()),
                },
            ],
            invariants: vec![
                SpecInvariant::EntrypointLimit {
                    id: "INV-THIN-MAIN".to_string(),
                    path_pattern: "crates/*-app/src/main.rs".to_string(),
                    max_lines: 150,
                    severity: FindingSeverity::P1,
                    reason: "Binary glue entrypoint must remain thin".to_string(),
                    provenance: Some("AGENTS.md#section-1".to_string()),
                },
                SpecInvariant::RealtimeZone {
                    id: "INV-RT-ZERO-ALLOC".to_string(),
                    path_patterns: vec!["**/src/rt/**".to_string()],
                    reason: "Hard real-time loop zone forbids heap allocations and locks"
                        .to_string(),
                    provenance: Some("AGENTS.md#section-2".to_string()),
                },
            ],
            verification_gates: vec![
                SpecVerificationGate {
                    id: "repo-gate".to_string(),
                    command: vec!["sh".to_string(), "scripts/repo-gate.sh".to_string()],
                    scope: VerificationGateScope::Stage,
                    timeout_secs: 120,
                    provenance: Some("scripts/repo-gate.sh".to_string()),
                },
                SpecVerificationGate {
                    id: "cargo-clippy-workspace".to_string(),
                    command: vec![
                        "cargo".to_string(),
                        "clippy".to_string(),
                        "--workspace".to_string(),
                        "--all-targets".to_string(),
                        "--locked".to_string(),
                        "--".to_string(),
                        "-D".to_string(),
                        "warnings".to_string(),
                    ],
                    scope: VerificationGateScope::Wave,
                    timeout_secs: 240,
                    provenance: Some("AGENTS.md#verification".to_string()),
                },
            ],
            governance: SpecGovernance::default(),
            conflicts: Vec::new(),
        }
    }
}

/// Deterministic policy readiness classification returned by `assess_policy_readiness`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyReadinessState {
    /// `.orca/policy.toml` is configured, locked by `.orca/policy.lock`, and has 0 drift findings.
    ReadyLocked,
    /// Neither `.orca/policy.toml` nor a valid locked policy exists yet.
    MissingPolicy,
    /// `.orca/policy.toml` is an unconfigured neutral scaffold on a multi-crate workspace.
    UnconfiguredScaffold,
    /// `.orca/policy.toml` exists and is configured, but `.orca/policy.lock` is missing.
    Unlocked,
    /// `.orca/policy.lock` exists, but policy/spec/Cargo drift was detected.
    Drifted,
}

/// Complete deterministic readiness assessment for zero-touch policy bootstrap & drift detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyReadinessReport {
    pub state: PolicyReadinessState,
    pub repo_root: String,
    pub spec_ir_path: String,
    pub policy_path: String,
    pub lock_path: String,
    pub git_excluded: bool,
    pub scaffold_only: bool,
    #[serde(default)]
    pub drift_findings: Vec<PolicyDriftFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts_path: Option<String>,
    #[serde(default)]
    pub raw_sources: Vec<String>,
    pub has_shadow_backup: bool,
}

fn default_spec_ir_schema_version() -> u32 {
    SPEC_IR_SCHEMA_VERSION
}

fn default_ecosystem() -> String {
    "rust".to_string()
}

fn default_gate_scope() -> VerificationGateScope {
    VerificationGateScope::Stage
}

fn default_gate_timeout_secs() -> u64 {
    120
}

fn default_p0() -> FindingSeverity {
    FindingSeverity::P0
}

fn default_p1() -> FindingSeverity {
    FindingSeverity::P1
}

fn default_true() -> bool {
    true
}

fn default_delivery_mode() -> DeliveryMode {
    DeliveryMode::LocalBranch
}

fn default_protected_branches() -> Vec<String> {
    vec![
        "main".to_string(),
        "master".to_string(),
        "release/*".to_string(),
    ]
}

fn default_required_roles() -> Vec<String> {
    vec![
        "lead".to_string(),
        "core".to_string(),
        "backend".to_string(),
        "frontend".to_string(),
        "audit".to_string(),
        "ops".to_string(),
    ]
}

fn default_held_out_prefixes() -> Vec<String> {
    vec![DEFAULT_HELD_OUT_PREFIX.to_string()]
}
