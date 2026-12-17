use std::fs;
use std::path::Path;

use orca_substrate::{SandboxMode, SlotHandle};
use orca_types::{
    FindingSeverity, OracleEvidence, OracleSpec, OrcaResult, RadarFinding,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::oracles::probe_advanced_oracle_tools;
use crate::radar::scan_source_for_radar;
use crate::runner::DetachedActivityRunner;

/// Selective Tier C formal & concurrency verification backends (`S-VAA` Block 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FormalToolKind {
    Miri,
    Loom,
    Kani,
    Verus,
}

impl FormalToolKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Miri => "miri",
            Self::Loom => "loom",
            Self::Kani => "kani",
            Self::Verus => "verus",
        }
    }
}

/// Target specification for Selective Tier C formal verification (P0 kernels only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FormalTargetSpec {
    pub crate_name: String,
    pub crate_root_rel: String,
    pub p0_kernel: bool,
    pub tool: FormalToolKind,
    pub harness_or_test: String,
    pub timeout_secs: u64,
}

/// Honest outcome of Selective Tier C verification (follows VCG 2026 explicit downgrade semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FormalVerificationStatus {
    Verified,
    Failed,
    DowngradedUnavailable,
    SkippedNonP0,
}

/// Structured report from `run_selective_tier_c`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FormalVerificationReport {
    pub crate_name: String,
    pub tool: FormalToolKind,
    pub harness_or_test: String,
    pub p0_kernel: bool,
    pub status: FormalVerificationStatus,
    pub downgrade_label: Option<String>,
    pub p0_static_invariants_clean: bool,
    pub p0_radar_findings: Vec<RadarFinding>,
    pub oracle_evidence: Option<OracleEvidence>,
}

/// Runs Selective Tier C formal verification (`Miri` / `Loom` / `AWS Kani` / `Verus`) on P0 kernels.
///
/// - Non-P0 crates (UI, glue, docs) immediately return `SkippedNonP0` with zero formal overhead.
/// - P0 kernels always run our 0-token P0 static invariant gate (zero prod panics, zero RT blocking,
///   zero unsafe SHM zeroing/aliasing), then execute the requested Tier C backend if installed,
///   or disclose an explicit VCG-style `DowngradedUnavailable` label when absent on the host.
pub async fn run_selective_tier_c(
    slot: &SlotHandle,
    target: &FormalTargetSpec,
    sandbox_mode: SandboxMode,
    offline: bool,
) -> OrcaResult<FormalVerificationReport> {
    if !target.p0_kernel {
        return Ok(FormalVerificationReport {
            crate_name: target.crate_name.clone(),
            tool: target.tool,
            harness_or_test: target.harness_or_test.clone(),
            p0_kernel: false,
            status: FormalVerificationStatus::SkippedNonP0,
            downgrade_label: Some("NonP0(TierBTestedOnly)".to_string()),
            p0_static_invariants_clean: true,
            p0_radar_findings: Vec::new(),
            oracle_evidence: None,
        });
    }

    // Always verify P0 static invariants over the crate's `src/` tree first (0 tokens, < 5 ms).
    let p0_radar_findings = scan_crate_src_for_p0(&slot.slot_root, &target.crate_root_rel)?;
    let p0_static_invariants_clean = !p0_radar_findings
        .iter()
        .any(|f| f.severity == FindingSeverity::P0);

    if !p0_static_invariants_clean {
        return Ok(FormalVerificationReport {
            crate_name: target.crate_name.clone(),
            tool: target.tool,
            harness_or_test: target.harness_or_test.clone(),
            p0_kernel: true,
            status: FormalVerificationStatus::Failed,
            downgrade_label: None,
            p0_static_invariants_clean: false,
            p0_radar_findings,
            oracle_evidence: None,
        });
    }

    let probe = probe_advanced_oracle_tools();
    let (available, command) = match target.tool {
        FormalToolKind::Miri => (
            probe.miri_available,
            vec![
                "cargo".to_string(),
                "+nightly".to_string(),
                "miri".to_string(),
                "test".to_string(),
                "-p".to_string(),
                target.crate_name.clone(),
                target.harness_or_test.clone(),
            ],
        ),
        FormalToolKind::Loom => (
            // Loom runs under standard `cargo test --features loom` when the crate defines it.
            crate_has_loom_feature(&slot.slot_root, &target.crate_root_rel),
            vec![
                "cargo".to_string(),
                "test".to_string(),
                "-p".to_string(),
                target.crate_name.clone(),
                "--features".to_string(),
                "loom".to_string(),
                target.harness_or_test.clone(),
            ],
        ),
        FormalToolKind::Kani => (
            probe.kani_available,
            vec![
                "cargo".to_string(),
                "kani".to_string(),
                "-p".to_string(),
                target.crate_name.clone(),
                "--harness".to_string(),
                target.harness_or_test.clone(),
            ],
        ),
        FormalToolKind::Verus => (
            probe.verus_available,
            vec!["verus".to_string(), target.harness_or_test.clone()],
        ),
    };

    if !available {
        return Ok(FormalVerificationReport {
            crate_name: target.crate_name.clone(),
            tool: target.tool,
            harness_or_test: target.harness_or_test.clone(),
            p0_kernel: true,
            status: FormalVerificationStatus::DowngradedUnavailable,
            downgrade_label: Some(format!(
                "Downgraded({}Unavailable -> TierB+P0RadarVerified)",
                target.tool.as_str()
            )),
            p0_static_invariants_clean: true,
            p0_radar_findings,
            oracle_evidence: None,
        });
    }

    let runner = DetachedActivityRunner::new(sandbox_mode, offline);
    let oracle = OracleSpec {
        oracle_id: format!("tier-c-{}-{}", target.tool.as_str(), target.harness_or_test),
        command,
        timeout_secs: target.timeout_secs.max(30),
        is_held_out: false,
    };
    let (ev, _tier) = runner
        .run_oracle(
            slot,
            &oracle,
            &[target.crate_root_rel.clone(), "Cargo.lock".to_string()],
            &[],
        )
        .await?;
    let status = if ev.passed {
        FormalVerificationStatus::Verified
    } else {
        FormalVerificationStatus::Failed
    };

    Ok(FormalVerificationReport {
        crate_name: target.crate_name.clone(),
        tool: target.tool,
        harness_or_test: target.harness_or_test.clone(),
        p0_kernel: true,
        status,
        downgrade_label: None,
        p0_static_invariants_clean: true,
        p0_radar_findings,
        oracle_evidence: Some(ev),
    })
}

/// Generates a standard AWS Kani bounded-model-checking proof harness stub for a P0 Rust kernel function.
pub fn generate_kani_harness_template(crate_name: &str, harness_name: &str, invariant_note: &str) -> String {
    format!(
        r#"#[cfg(kani)]
mod kani_proofs {{
    // P0 Kernel Bounded Model Checking Harness for `{crate_name}`
    // Invariant: {invariant_note}
    #[kani::proof]
    #[kani::unwind(8)]
    fn {harness_name}() {{
        let cap: usize = kani::any();
        kani::assume(cap > 0 && cap <= 64);
        let len: usize = kani::any();
        kani::assume(len <= cap);
        assert!(len <= cap);
    }}
}}
"#
    )
}

fn crate_has_loom_feature(slot_root: &Path, crate_root_rel: &str) -> bool {
    let manifest = slot_root.join(crate_root_rel).join("Cargo.toml");
    fs::read_to_string(manifest)
        .map(|txt| txt.contains("[features]") && txt.contains("loom"))
        .unwrap_or(false)
}

fn scan_crate_src_for_p0(slot_root: &Path, crate_root_rel: &str) -> OrcaResult<Vec<RadarFinding>> {
    let src_dir = if crate_root_rel == "." {
        slot_root.join("src")
    } else {
        slot_root.join(crate_root_rel).join("src")
    };
    let mut findings = Vec::new();
    if !src_dir.is_dir() {
        return Ok(findings);
    }
    walk_src_radar(slot_root, &src_dir, &mut findings)?;
    Ok(findings)
}

fn walk_src_radar(root: &Path, dir: &Path, out: &mut Vec<RadarFinding>) -> OrcaResult<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_src_radar(root, &path, out)?;
        } else if ft.is_file() && path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| path.to_string_lossy().into_owned());
            let src = fs::read_to_string(&path)?;
            out.extend(scan_source_for_radar(&rel, &src));
        }
    }
    Ok(())
}
