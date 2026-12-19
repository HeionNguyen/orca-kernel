use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{OrcaError, OrcaResult};
use crate::hash::{normalize_rel_path, paths_overlap, sha256_parts};

/// Risk-based assurance level driving proof & oracle admission strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceTier {
    Tier1Fast,
    Tier2Standard,
    Tier3Critical,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
struct RawFrameSpec {
    read_footprint: Vec<String>,
    write_footprint: Vec<String>,
    forbidden_footprint: Vec<String>,
    held_out_oracle_prefixes: Vec<String>,
}

/// Separation-Logic Frame `(R_i, W_i, X_i)` plus held-out oracle isolation prefixes (`P_held`).
///
/// Invariant enforced on construction & deserialization:
/// - `write_footprint` is non-empty for mutating tasks or may be empty for read-only audit tasks.
/// - `W_i ∩ X_i = ∅` (no path overlaps between write and forbidden footprints).
/// - `W_i ∩ P_held = ∅` and `R_i ∩ P_held = ∅` (workers never read or write held-out oracles).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawFrameSpec")]
pub struct FrameSpec {
    pub read_footprint: Vec<String>,
    pub write_footprint: Vec<String>,
    pub forbidden_footprint: Vec<String>,
    pub held_out_oracle_prefixes: Vec<String>,
}

impl TryFrom<RawFrameSpec> for FrameSpec {
    type Error = OrcaError;

    fn try_from(raw: RawFrameSpec) -> Result<Self, Self::Error> {
        FrameSpec::new(
            raw.read_footprint,
            raw.write_footprint,
            raw.forbidden_footprint,
            raw.held_out_oracle_prefixes,
        )
    }
}

impl FrameSpec {
    pub fn new(
        read_footprint: Vec<String>,
        write_footprint: Vec<String>,
        forbidden_footprint: Vec<String>,
        held_out_oracle_prefixes: Vec<String>,
    ) -> OrcaResult<Self> {
        let reads = norm_sorted(&read_footprint)?;
        let writes = norm_sorted(&write_footprint)?;
        let forbidden = norm_sorted(&forbidden_footprint)?;
        let held_out = norm_sorted(&held_out_oracle_prefixes)?;

        for w in &writes {
            for x in &forbidden {
                if paths_overlap(w, x) {
                    return Err(OrcaError::FrameViolation(format!(
                        "write_footprint '{w}' overlaps forbidden_footprint '{x}'"
                    )));
                }
            }
            for h in &held_out {
                if paths_overlap(w, h) {
                    return Err(OrcaError::FrameViolation(format!(
                        "write_footprint '{w}' overlaps held_out_oracle_prefix '{h}'"
                    )));
                }
            }
        }
        for r in &reads {
            for h in &held_out {
                if paths_overlap(r, h) {
                    return Err(OrcaError::FrameViolation(format!(
                        "read_footprint '{r}' overlaps held_out_oracle_prefix '{h}'"
                    )));
                }
            }
        }

        Ok(Self {
            read_footprint: reads,
            write_footprint: writes,
            forbidden_footprint: forbidden,
            held_out_oracle_prefixes: held_out,
        })
    }
}

/// Assume-Guarantee contract clause pair `(A_i, G_i)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AssumeGuarantee {
    pub assumes: Vec<String>,
    pub guarantees: Vec<String>,
}

/// Machine-checkable obligation bound to a deterministic oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ObligationIR {
    pub obligation_id: String,
    pub description: String,
    pub oracle_id: String,
    pub required: bool,
}

/// Deterministic command or verification predicate executed by `orca-verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OracleSpec {
    pub oracle_id: String,
    pub command: Vec<String>,
    pub timeout_secs: u64,
    pub is_held_out: bool,
}

/// Single task/stage node inside a wave contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StageContract {
    pub stage_id: String,
    pub wave_index: u32,
    pub crate_name: String,
    pub objective: String,
    pub frame: FrameSpec,
    pub assume_guarantee: AssumeGuarantee,
    pub obligations: Vec<ObligationIR>,
    pub oracles: Vec<OracleSpec>,
    pub tier: AssuranceTier,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
struct RawContractIR {
    contract_id: String,
    schema_version: u32,
    repo_base_commit: String,
    stages: Vec<StageContract>,
}

/// Proof-Carrying Assume-Guarantee Contract IR (`PC-AGC`) governing an entire run or wave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawContractIR")]
pub struct ContractIR {
    pub contract_id: String,
    pub schema_version: u32,
    pub repo_base_commit: String,
    pub stages: Vec<StageContract>,
}

impl TryFrom<RawContractIR> for ContractIR {
    type Error = OrcaError;

    fn try_from(raw: RawContractIR) -> Result<Self, Self::Error> {
        ContractIR::new(
            raw.contract_id,
            raw.schema_version,
            raw.repo_base_commit,
            raw.stages,
        )
    }
}

impl ContractIR {
    pub fn new(
        contract_id: String,
        schema_version: u32,
        repo_base_commit: String,
        stages: Vec<StageContract>,
    ) -> OrcaResult<Self> {
        if contract_id.trim().is_empty() {
            return Err(OrcaError::ContractError(
                "contract_id cannot be empty".to_string(),
            ));
        }
        if schema_version == 0 {
            return Err(OrcaError::ContractError(
                "schema_version must be >= 1".to_string(),
            ));
        }
        if repo_base_commit.trim().is_empty() {
            return Err(OrcaError::ContractError(
                "repo_base_commit cannot be empty".to_string(),
            ));
        }
        if stages.is_empty() {
            return Err(OrcaError::ContractError(
                "ContractIR must contain at least one stage".to_string(),
            ));
        }
        let mut seen_ids = BTreeSet::new();
        for stage in &stages {
            if stage.stage_id.trim().is_empty() {
                return Err(OrcaError::ContractError(
                    "stage_id cannot be empty".to_string(),
                ));
            }
            if !seen_ids.insert(stage.stage_id.clone()) {
                return Err(OrcaError::ContractError(format!(
                    "duplicate stage_id '{}' in ContractIR",
                    stage.stage_id
                )));
            }
            if stage.assume_guarantee.guarantees.is_empty() {
                return Err(OrcaError::ContractError(format!(
                    "stage '{}' must declare at least one guarantee",
                    stage.stage_id
                )));
            }
            if stage.obligations.is_empty() {
                return Err(OrcaError::ContractError(format!(
                    "stage '{}' must declare at least one obligation",
                    stage.stage_id
                )));
            }
            let oracle_ids: BTreeSet<&str> = stage
                .oracles
                .iter()
                .map(|o| o.oracle_id.as_str())
                .collect();
            for obl in &stage.obligations {
                if !oracle_ids.contains(obl.oracle_id.as_str()) {
                    return Err(OrcaError::ContractError(format!(
                        "stage '{}' obligation '{}' references unknown oracle '{}'",
                        stage.stage_id, obl.obligation_id, obl.oracle_id
                    )));
                }
            }
            for oracle in &stage.oracles {
                if oracle.command.is_empty() {
                    return Err(OrcaError::ContractError(format!(
                        "stage '{}' oracle '{}' has empty command",
                        stage.stage_id, oracle.oracle_id
                    )));
                }
                if oracle.timeout_secs == 0 {
                    return Err(OrcaError::ContractError(format!(
                        "stage '{}' oracle '{}' must have timeout_secs > 0",
                        stage.stage_id, oracle.oracle_id
                    )));
                }
            }
        }
        Ok(Self {
            contract_id,
            schema_version,
            repo_base_commit,
            stages,
        })
    }

    /// Canonical content hash of this `ContractIR`.
    pub fn contract_hash(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        sha256_parts(&[b"orca.contract_ir.v1", &bytes])
    }
}

/// Hard upper line budget for any Two-Tier Push Capsule (guaranteed single non-truncated read).
pub const MAX_PUSH_CAPSULE_LINES: usize = 400;

/// Audit finding severity level used by Quotient Fix Contract synthesis (`C_slice ⊘ C_passed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    #[serde(alias = "P0")]
    P0,
    #[serde(alias = "P1")]
    P1,
    #[serde(alias = "P2")]
    P2,
}

/// Machine-readable audit finding driving Round-2+ Quotient Fix Contracts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditFinding {
    pub finding_id: String,
    pub severity: FindingSeverity,
    pub stage_id: String,
    pub rel_path: String,
    pub symbol_hint: Option<String>,
    pub obligation_id: Option<String>,
    pub description: String,
}

/// Policy-budgeted Two-Tier Push Capsule projected from `ContractIR` + `S-Glean` using atomic semantic units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PushCapsule {
    pub stage_id: String,
    pub contract_hash: String,
    pub max_lines_budget: usize,
    pub total_lines: usize,
    pub envelope_lines: usize,
    pub upstream_interface_lines: usize,
    pub target_skeleton_slice_lines: usize,
    pub oracle_pull_lines: usize,
    #[serde(default)]
    pub estimated_tokens: usize,
    #[serde(default)]
    pub token_budget: usize,
    #[serde(default)]
    pub elided_semantic_units: usize,
    pub markdown: String,
}

fn norm_sorted(paths: &[String]) -> OrcaResult<Vec<String>> {
    let mut set = BTreeSet::new();
    for p in paths {
        set.insert(normalize_rel_path(p)?);
    }
    Ok(set.into_iter().collect())
}
