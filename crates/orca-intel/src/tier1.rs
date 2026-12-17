use std::path::Path;
use std::process::{Command, Stdio};

use orca_types::{CoverageGap, ProvenanceTier};
use serde::{Deserialize, Serialize};

/// Availability probe for optional Tier 1 compiler-grade backends (`rust-analyzer scip` & `rustdoc JSON`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier1Capabilities {
    pub rust_analyzer_scip_available: bool,
    pub rustdoc_json_available: bool,
    pub active_tiers: Vec<ProvenanceTier>,
    pub probe_gaps: Vec<CoverageGap>,
}

/// Probes host toolchain for optional Tier 1A (`rust-analyzer scip`) and Tier 1B (`rustdoc --output-format json`).
///
/// Always degrades honestly to Tier 0 (`ra_ap_syntax` + Stack Graphs) and records transparent `CoverageGap`s.
/// Never triggers network toolchain auto-installs (`+nightly` proxy downloads) or blocks on `stdin`.
pub fn probe_tier1_capabilities() -> Tier1Capabilities {
    let mut active_tiers = vec![ProvenanceTier::Cst, ProvenanceTier::StackGraph];
    let mut probe_gaps = Vec::new();

    let rust_analyzer_scip_available = Command::new("rust-analyzer")
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if rust_analyzer_scip_available {
        active_tiers.push(ProvenanceTier::Scip);
    } else {
        probe_gaps.push(CoverageGap {
            rel_path: ".".to_string(),
            line: 0,
            reason: "Tier 1A `rust-analyzer scip` not installed on toolchain; operating on Tier 0 CST + StackGraph".to_string(),
        });
    }

    let rustdoc_json_available = has_installed_nightly_toolchain();
    if rustdoc_json_available {
        active_tiers.push(ProvenanceTier::Rustdoc);
    } else {
        probe_gaps.push(CoverageGap {
            rel_path: ".".to_string(),
            line: 0,
            reason: "Tier 1B nightly `rustdoc --output-format json` unavailable; public API projected via Tier 0 CST".to_string(),
        });
    }

    Tier1Capabilities {
        rust_analyzer_scip_available,
        rustdoc_json_available,
        active_tiers,
        probe_gaps,
    }
}

fn has_installed_nightly_toolchain() -> bool {
    Command::new("rustup")
        .args(["toolchain", "list"])
        .stdin(Stdio::null())
        .output()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|line| line.trim_start().starts_with("nightly"))
        })
        .unwrap_or(false)
}

/// Lightweight parser for an exported SCIP JSON index (`index.scip.json`) or `rustdoc JSON` file
/// when produced by an external CI/developer toolchain step.
#[derive(Debug, Clone, Deserialize)]
pub struct ExternalRustdocCrate {
    #[serde(default)]
    pub root: serde_json::Value,
    #[serde(default)]
    pub index: serde_json::Map<String, serde_json::Value>,
}

/// Reads an optional pre-generated `rustdoc --output-format json` artifact and returns the count of indexed items.
pub fn inspect_rustdoc_json(path: &Path) -> Result<usize, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let parsed: ExternalRustdocCrate = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    Ok(parsed.index.len())
}
