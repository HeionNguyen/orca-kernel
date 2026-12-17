use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contract::FindingSeverity;
use crate::hash::sha256_parts;

/// CoW shadow slot provisioning backend actually executed on the host OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProvisionMethod {
    /// macOS APFS `clonefile(2)` O(1) copy-on-write clone.
    ApfsClonefile,
    /// Linux `FICLONE` ioctl reflink copy.
    LinuxReflink,
    /// Portable CoW-aware tree copy fallback (excluding `target/` and `.git/`).
    TreeCopyFallback,
}

/// Honest OS write-confinement tier achieved by the substrate sandbox driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConfinementTier {
    /// macOS Seatbelt SBPL (`sandbox-exec`) kernel enforcement.
    MacOsSeatbelt,
    /// Linux Bubblewrap (`bwrap`) mount/user namespace enforcement.
    LinuxBubblewrap,
    /// Linux Landlock LSM filesystem confinement.
    LinuxLandlock,
    /// Explicit transactional Airlock mode (pre-exec policy check + post-exec snapshot diff & atomic rollback of out-of-frame mutations).
    TransactionalAirlock,
}

/// 4-Tier Stratified Rust Oracle Ladder (`S-VAA` Block 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OracleTier {
    /// 0-cost mechanical: `rustc`, `clippy`, SemVer/API diff, 6-class static radar.
    TierA,
    /// Executable behavioral: unit/integration/proptest/`assert_no_alloc` + `P_held`.
    TierB,
    /// Diff-scoped mutation hardening (`cargo-mutants --in-diff` / built-in AST mutator).
    TierBPlus,
    /// Selective formal/concurrency verification (`Miri`, `Loom`, `AWS Kani`, `Verus`).
    TierC,
}

/// Explicit oracle visibility separating builder-visible tests (`P_pub`) from evaluator-held tests (`P_held`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OracleVisibility {
    Public,
    HeldOut,
}

/// Cryptographically verifiable evidence record from a single oracle execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OracleEvidence {
    pub oracle_id: String,
    pub command: Vec<String>,
    pub is_held_out: bool,
    pub exit_code: i32,
    pub passed: bool,
    pub duration_ms: u64,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
}

/// Diff-scoped mutation hardening result (`Tier B+`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MutationSummary {
    pub mutants_tested: u32,
    pub killed: u32,
    pub survived: u32,
    pub equivalent: u32,
    pub timeout: u32,
    /// Mutation kill ratio in basis points (`0..=10000`, where `10000` = `100.00%`).
    pub score_bps: u32,
    pub surviving_descriptions: Vec<String>,
}

/// Machine-auditable proof row binding one `OBL-*` obligation to its tier, downgrade disclosure, and fresh evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ObligationProof {
    pub obligation_id: String,
    pub assurance_tier: OracleTier,
    pub downgrade_label: Option<String>,
    pub oracle_ids: Vec<String>,
    pub includes_held_out: bool,
    pub fresh_for_tree: String,
    pub passed: bool,
}

/// Final admission gate verdict produced by `orca-verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionVerdict {
    Admitted,
    RejectedFrameViolation,
    RejectedStaleCandidate,
    RejectedOracleFailed,
    RejectedMissingObligation,
    RejectedHeldOutFailed,
    RejectedMutationSurvived,
    RejectedReceiptTampered,
}

/// `in-toto`-inspired Candidate-Bound Assurance Receipt proving a task's output satisfies its `StageContract`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AssuranceReceipt {
    pub receipt_id: String,
    pub run_id: String,
    pub task_id: String,
    pub stage_id: String,
    pub contract_hash: String,
    pub base_tree_hash: String,
    pub candidate_tree_hash: String,
    pub touched_files: Vec<String>,
    pub confinement_tier: ConfinementTier,
    pub provision_method: ProvisionMethod,
    pub oracle_results: Vec<OracleEvidence>,
    pub verdict: AdmissionVerdict,
    pub created_at_ms: i64,
    pub receipt_digest: String,
}

impl AssuranceReceipt {
    /// Computes the canonical tamper-evident digest covering all receipt fields except `receipt_digest`.
    pub fn compute_digest(&self) -> String {
        let mut clone = self.clone();
        clone.receipt_digest.clear();
        let bytes = serde_json::to_vec(&clone).unwrap_or_default();
        sha256_parts(&[b"orca.assurance_receipt.v1", &bytes])
    }

    /// Returns `true` iff `self.receipt_digest` matches the freshly computed canonical digest.
    pub fn verify_digest(&self) -> bool {
        !self.receipt_digest.is_empty() && self.receipt_digest == self.compute_digest()
    }
}

/// Full `in-toto` Supply-Chain Link (`orca.assurance-receipt/v2`) chaining `materials_sha -> products_sha`
/// across waves with explicit `obligation_matrix`, `early_cutoff_eligible`, and `MutationSummary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InTotoLink {
    pub schema: String,
    pub in_toto_step: String,
    pub run_id: String,
    pub task_id: String,
    pub stage_id: String,
    pub contract_ir_sha: String,
    pub materials_tree_sha: String,
    pub products_tree_sha: String,
    pub interface_sha_changed: bool,
    pub early_cutoff_eligible: bool,
    pub obligation_matrix: Vec<ObligationProof>,
    pub mutation_summary: Option<MutationSummary>,
    pub radar_blocking_count: u32,
    pub verdict: AdmissionVerdict,
    pub created_at_ms: i64,
    pub link_digest: String,
}

impl InTotoLink {
    pub fn compute_digest(&self) -> String {
        let mut clone = self.clone();
        clone.link_digest.clear();
        let bytes = serde_json::to_vec(&clone).unwrap_or_default();
        sha256_parts(&[b"orca.in_toto_link.v2", &bytes])
    }

    pub fn verify_digest(&self) -> bool {
        !self.link_digest.is_empty() && self.link_digest == self.compute_digest()
    }
}

/// 6-Class 0-Token Static Radar classification (`S-VAA` Tier A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RadarClass {
    PanicInProd,
    UnsafeAliasingOrZeroing,
    BlockingInAsyncOrRt,
    SecretLeak,
    WildcardOmission,
    ScopeOrBoundaryBreach,
}

/// Single mechanical finding emitted by the 6-Class Static Radar (`0` LLM tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RadarFinding {
    pub rule_id: String,
    pub class: RadarClass,
    pub severity: FindingSeverity,
    pub rel_path: String,
    pub line: u32,
    pub enclosing: Option<String>,
    pub snippet: String,
    pub message: String,
}
