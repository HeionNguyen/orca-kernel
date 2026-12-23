use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contract::FindingSeverity;

/// Declarative file-size invariant (e.g. thin entrypoint `main.rs <= 150` lines).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EntrypointLimitRule {
    /// Glob pattern matching workspace-relative file paths (e.g. `"crates/*-app/src/main.rs"`).
    pub path_pattern: String,
    /// Maximum allowed line count before emitting a finding.
    pub max_lines: usize,
    #[serde(default = "default_p1_severity")]
    pub severity: FindingSeverity,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Declarative import-boundary invariant checked at the `ra_ap_syntax` CST `use` level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForbiddenImportRule {
    /// Human-readable rule identifier (defaults to `"RADAR-LAYER-INVERSION"`).
    #[serde(default = "default_layer_rule_id")]
    pub rule_id: String,
    /// Glob patterns for source files subject to this boundary rule.
    pub path_patterns: Vec<String>,
    /// Import prefixes disallowed on CST `use` trees within matching files.
    pub forbidden_prefixes: Vec<String>,
    #[serde(default = "default_p0_severity")]
    pub severity: FindingSeverity,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Compiler-grade Cargo DAG dependency boundary rule checked directly on `Cargo.toml` metadata ($O(|E|)$).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CargoBoundaryRule {
    /// Rule identifier emitted when a crate violates this Cargo DAG boundary.
    #[serde(default = "default_dag_boundary_rule_id")]
    pub rule_id: String,
    /// Source architectural tiers (`topology.rules[].tier_tag`) subject to this dependency guard.
    pub from_tiers: Vec<String>,
    /// Disallowed external or internal crate name globs (e.g. `"*-storage"`, `"*-engine"`).
    #[serde(default)]
    pub forbidden_crates: Vec<String>,
    /// Disallowed target architectural tiers (e.g. `"backend"`, `"ui"`).
    #[serde(default)]
    pub forbidden_tiers: Vec<String>,
    #[serde(default = "default_p0_severity")]
    pub severity: FindingSeverity,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Declarative static radar policy (generic Rust-first safety mechanisms parameterized by repo policy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RadarPolicy {
    /// Glob patterns identifying hard real-time / zero-alloc / lock-free critical paths.
    #[serde(default = "default_rt_paths")]
    pub critical_rt_paths: Vec<String>,
    /// Repo-specific entrypoint line-budget rules (empty by default in neutral policy).
    #[serde(default)]
    pub entrypoint_limits: Vec<EntrypointLimitRule>,
    /// Repo-specific CST import-boundary rules (empty by default in neutral policy).
    #[serde(default)]
    pub forbidden_imports: Vec<ForbiddenImportRule>,
    /// Repo-specific Cargo.toml DAG dependency boundary rules (empty by default in neutral policy).
    #[serde(default)]
    pub cargo_boundaries: Vec<CargoBoundaryRule>,
    /// Flag `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, `dbg!` in non-test code.
    #[serde(default = "default_true")]
    pub check_prod_panics: bool,
    /// Flag suspected credential / private key markers in all files.
    #[serde(default = "default_true")]
    pub check_hardcoded_secrets: bool,
    /// Flag `_ =>` wildcard match arms as P2 advisories.
    #[serde(default = "default_true")]
    pub check_wildcard_arms: bool,
}

impl Default for RadarPolicy {
    fn default() -> Self {
        Self {
            critical_rt_paths: default_rt_paths(),
            entrypoint_limits: Vec::new(),
            forbidden_imports: Vec::new(),
            cargo_boundaries: Vec::new(),
            check_prod_panics: true,
            check_hardcoded_secrets: true,
            check_wildcard_arms: true,
        }
    }
}

fn default_rt_paths() -> Vec<String> {
    vec!["**/src/rt/**".to_string(), "**/rt/**".to_string()]
}

fn default_layer_rule_id() -> String {
    "RADAR-LAYER-INVERSION".to_string()
}

fn default_dag_boundary_rule_id() -> String {
    "RADAR-CARGO-DAG-BOUNDARY".to_string()
}

fn default_p0_severity() -> FindingSeverity {
    FindingSeverity::P0
}

fn default_p1_severity() -> FindingSeverity {
    FindingSeverity::P1
}

fn default_true() -> bool {
    true
}
