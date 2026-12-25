use std::fs;
use std::path::Path;
use std::process::Command;

use orca_types::{DeliveryMode, OrcaError, OrcaResult, WorkspacePolicy};
use tempfile::TempDir;

fn orca_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn run_orca(args: &[&str]) -> OrcaResult<(bool, String, String)> {
    let out = Command::new(orca_bin())
        .args(args)
        .output()
        .map_err(|e| OrcaError::Io(format!("failed to invoke orca-kernel: {e}")))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn create_demo_rust_workspace(repo: &Path, include_ui_conflict: bool) -> OrcaResult<()> {
    fs::create_dir_all(repo.join(".orca"))?;
    fs::create_dir_all(repo.join("scripts"))?;
    fs::create_dir_all(repo.join("crates/demo-proto/src"))?;
    fs::create_dir_all(repo.join("crates/demo-engine/src/rt"))?;
    fs::create_dir_all(repo.join("crates/demo-ui/src"))?;
    fs::create_dir_all(repo.join("crates/demo-extra/src"))?;
    fs::create_dir_all(repo.join("crates/demo-app/src"))?;

    fs::write(
        repo.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = [
    "crates/demo-proto",
    "crates/demo-engine",
    "crates/demo-ui",
    "crates/demo-extra",
    "crates/demo-app",
]

[workspace.package]
edition = "2024"
repository = "https://github.com/example/demo-ws"

[workspace.lints.clippy]
unwrap_used = "deny"
panic = "deny"
"#,
    )?;

    fs::write(
        repo.join("AGENTS.md"),
        "# Demo Workspace Rules\n- UI cannot depend on backend or vst3.\n- demo-app main.rs <= 150 lines.\n",
    )?;
    fs::write(
        repo.join("scripts/repo-gate.sh"),
        "#!/usr/bin/env bash\nset -euo pipefail\necho ok\n",
    )?;

    fs::write(
        repo.join("crates/demo-proto/Cargo.toml"),
        "[package]\nname = \"demo-proto\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/demo-proto/src/lib.rs"),
        "pub struct SharedEvent { pub id: u64 }\n",
    )?;

    fs::write(
        repo.join("crates/demo-engine/Cargo.toml"),
        "[package]\nname = \"demo-engine\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\n",
    )?;
    // Intentional Q2b legacy debt: `.unwrap()` in non-test production code.
    fs::write(
        repo.join("crates/demo-engine/src/lib.rs"),
        "pub mod rt;\npub fn compute(v: Option<u64>) -> u64 { v.unwrap() }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/src/rt/mod.rs"),
        "pub fn tick(x: u64) -> u64 { x.wrapping_add(1) }\n",
    )?;

    let ui_deps = if include_ui_conflict {
        "demo-proto = { path = \"../demo-proto\" }\ndemo-engine = { path = \"../demo-engine\" }\n"
    } else {
        "demo-proto = { path = \"../demo-proto\" }\n"
    };
    fs::write(
        repo.join("crates/demo-ui/Cargo.toml"),
        format!(
            "[package]\nname = \"demo-ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{ui_deps}"
        ),
    )?;
    fs::write(
        repo.join("crates/demo-ui/src/lib.rs"),
        "pub fn render(e: &demo_proto::SharedEvent) -> u64 { e.id }\n",
    )?;

    // Uncovered crate (`demo-extra`) with no explicit topology rule.
    fs::write(
        repo.join("crates/demo-extra/Cargo.toml"),
        "[package]\nname = \"demo-extra\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/demo-extra/src/lib.rs"),
        "pub fn extra() -> u32 { 7 }\n",
    )?;

    // Bloated `main.rs` (165 lines > 150 limit) -> Q2b LegacyDebt.
    fs::write(
        repo.join("crates/demo-app/Cargo.toml"),
        "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\ndemo-engine = { path = \"../demo-engine\" }\ndemo-ui = { path = \"../demo-ui\" }\n",
    )?;
    let mut main_src = String::from("fn main() {\n");
    for i in 0..162 {
        main_src.push_str(&format!("    let _x{i} = {i}u32;\n"));
    }
    main_src.push_str("}\n");
    fs::write(repo.join("crates/demo-app/src/main.rs"), main_src)?;

    // Policy derived from AGENTS.md with provenance and planned forward guards (`vst3`, `clack-host`).
    fs::write(
        repo.join(".orca/policy.toml"),
        r#"schema_version = 2
project_name = "demo-ws"
ecosystem = "rust"

[sources]
normative_docs = ["AGENTS.md"]
gate_scripts = ["scripts/repo-gate.sh"]
inherit_cargo_workspace_lints = true

[topology]
default_tier = "backend"
default_owner = "backend"
held_out_prefixes = ["held_out_tests"]

[[topology.rules]]
crate_patterns = ["*-proto"]
path_patterns = ["crates/*-proto/**"]
tier_tag = "shared"
owner_role = "core"
provenance = "AGENTS.md#L1"

[[topology.rules]]
crate_patterns = ["*-ui"]
path_patterns = ["crates/*-ui/**"]
tier_tag = "ui"
owner_role = "frontend"
provenance = "AGENTS.md#L2"

[[topology.rules]]
crate_patterns = ["*-app"]
path_patterns = ["crates/*-app/**"]
tier_tag = "glue"
owner_role = "core"
provenance = "AGENTS.md#L3"

[[topology.rules]]
crate_patterns = ["*-engine"]
path_patterns = ["crates/*-engine/**"]
tier_tag = "backend"
owner_role = "backend"
provenance = "AGENTS.md#L2"

[radar]
critical_rt_paths = ["**/src/rt/**"]
check_prod_panics = true
check_hardcoded_secrets = true
check_wildcard_arms = true

[[radar.entrypoint_limits]]
path_pattern = "crates/*-app/src/main.rs"
max_lines = 150
severity = "p1"
reason = "thin entrypoint"
provenance = "AGENTS.md#L3"

[[radar.cargo_boundaries]]
rule_id = "RADAR-DAG-UI-NO-BACKEND"
from_tiers = ["ui"]
forbidden_crates = ["vst3", "clack-host"]
forbidden_tiers = ["backend"]
severity = "p0"
reason = "UI cannot depend on backend or plugin crates"
provenance = "AGENTS.md#L2"
"#,
    )?;
    Ok(())
}

#[test]
fn v070_p2_gate_1_extract_facts_and_strict_schema_v2() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("ws");
    create_demo_rust_workspace(&repo, false)?;

    let facts_out = tmp.path().join("facts.json");
    let (ok, stdout, err) = run_orca(&[
        "policy",
        "extract-facts",
        "--repo",
        &repo.display().to_string(),
        "--out",
        &facts_out.display().to_string(),
    ])?;
    assert!(ok, "policy extract-facts failed: {err}");
    assert!(facts_out.is_file());

    let facts: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(facts["edition"], "2024");
    assert_eq!(facts["repository_url"], "https://github.com/example/demo-ws");
    assert_eq!(facts["workspace_lints"]["deny_unwrap_used"], true);
    assert_eq!(facts["workspace_lints"]["deny_panic"], true);

    let entrypoints = facts["entrypoints"]
        .as_array()
        .ok_or_else(|| OrcaError::Internal("expected entrypoints array".to_string()))?;
    assert!(entrypoints.iter().any(|e| {
        e["rel_path"] == "crates/demo-app/src/main.rs"
            && e["line_count"].as_u64().unwrap_or(0) > 150
    }));

    let crit = facts["critical_paths_detected"]
        .as_array()
        .ok_or_else(|| OrcaError::Internal("expected critical_paths_detected".to_string()))?;
    assert!(crit.iter().any(|p| p == "crates/demo-engine/src/rt/**"));

    let docs = facts["normative_docs"]
        .as_array()
        .ok_or_else(|| OrcaError::Internal("expected normative_docs".to_string()))?;
    assert!(
        docs.iter()
            .any(|d| d["rel_path"] == "AGENTS.md" && d["kind"] == "primary_normative")
    );
    assert!(
        docs.iter()
            .any(|d| d["rel_path"] == "scripts/repo-gate.sh" && d["kind"] == "gate_script")
    );

    // Minimal v2 manifest cleanly populates safe governance defaults, while legacy v1 is rejected.
    let minimal_v2 = r#"
schema_version = 2
project_name = "minimal-rust-app"

[topology]
default_tier = "backend"
default_owner = "backend"
"#;
    let minimal_v2_path = tmp.path().join("minimal_v2.policy.toml");
    fs::write(&minimal_v2_path, minimal_v2)?;
    let parsed_v2 = WorkspacePolicy::load_from_path(&minimal_v2_path)?;
    assert_eq!(parsed_v2.project_name, "minimal-rust-app");
    assert_eq!(parsed_v2.ecosystem, "rust");
    assert_eq!(parsed_v2.delivery.mode, DeliveryMode::LocalBranch);
    assert!(parsed_v2.delivery.require_human_gate);
    assert!(parsed_v2.workflow.require_policy_lock_fresh);
    assert_eq!(parsed_v2.goal.max_stagnant_rounds, 2);

    let legacy_v1 = "schema_version = 1\nproject_name = \"old\"\n";
    let legacy_v1_path = tmp.path().join("legacy_v1.policy.toml");
    fs::write(&legacy_v1_path, legacy_v1)?;
    assert!(
        WorkspacePolicy::load_from_path(&legacy_v1_path).is_err(),
        "legacy schema_version = 1 must be strictly rejected"
    );

    Ok(())
}

#[test]
fn v070_p2_gate_2_four_quadrant_reconciliation_q1_q2a_q2b_q3_q4() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("ws-reconcile");
    // Include Q4 HardConflict (`demo-ui -> demo-engine` in Cargo.toml)!
    create_demo_rust_workspace(&repo, true)?;
    let repo_s = repo.display().to_string();

    // 1. Reconcile with Q4 conflict present MUST exit non-zero and populate all 4 quadrants!
    let (ok, out, _err) = run_orca(&["policy", "reconcile", "--repo", &repo_s])?;
    assert!(!ok, "reconcile must fail when Q4 HardConflict exists");

    let rep: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(rep["ratifiable"], false);
    assert!(rep["verified_count"].as_u64().unwrap_or(0) >= 4);
    assert!(
        rep["planned_guard_count"].as_u64().unwrap_or(0) >= 2,
        "expected Q2a PlannedGuard for vst3 and clack-host, got: {rep}"
    );
    assert!(
        rep["legacy_debt_count"].as_u64().unwrap_or(0) >= 2,
        "expected Q2b LegacyDebt for bloated main.rs and .unwrap(), got: {rep}"
    );
    assert!(
        rep["uncovered_reality_count"].as_u64().unwrap_or(0) >= 1,
        "expected Q3 UncoveredReality for demo-extra, got: {rep}"
    );
    assert!(
        rep["hard_conflict_count"].as_u64().unwrap_or(0) >= 1,
        "expected Q4 HardConflict for demo-ui -> demo-engine, got: {rep}"
    );

    // 2. `policy lock` MUST refuse to stamp lockfile while Q4 HardConflict exists!
    let (lock_ok, _, lock_err) = run_orca(&["policy", "lock", "--repo", &repo_s])?;
    assert!(
        !lock_ok,
        "policy lock must reject Q4 HardConflict policy"
    );
    assert!(lock_err.contains("HardConflict"));

    // 3. Resolve the Q4 HardConflict (`demo-ui` no longer depends on `demo-engine`).
    fs::write(
        repo.join("crates/demo-ui/Cargo.toml"),
        "[package]\nname = \"demo-ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\n",
    )?;
    let (ok2, out2, err2) = run_orca(&["policy", "reconcile", "--repo", &repo_s])?;
    assert!(ok2, "reconcile after fixing Q4 failed: {err2}");
    let rep2: serde_json::Value = serde_json::from_str(&out2)?;
    assert_eq!(rep2["ratifiable"], true);
    assert_eq!(rep2["hard_conflict_count"], 0);
    // Q2a planned guards (`vst3`, `clack-host`) and Q2b/Q3 advisories are preserved transparently!
    assert!(rep2["planned_guard_count"].as_u64().unwrap_or(0) >= 2);
    assert!(rep2["legacy_debt_count"].as_u64().unwrap_or(0) >= 2);
    assert!(rep2["uncovered_reality_count"].as_u64().unwrap_or(0) >= 1);

    // 4. `policy lock` now succeeds and stamps `.orca/policy.lock`.
    let (lock_ok2, lock_out2, lock_err2) = run_orca(&["policy", "lock", "--repo", &repo_s])?;
    assert!(lock_ok2, "policy lock failed after Q4 resolved: {lock_err2}");
    let lock_json: serde_json::Value = serde_json::from_str(&lock_out2)?;
    assert_eq!(lock_json["reconcile_summary"]["hard_conflict_count"], 0);
    assert!(repo.join(".orca/policy.lock").is_file());

    Ok(())
}

#[test]
fn v070_p2_gate_3_policy_lock_and_continuous_drift_detection() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("ws-drift");
    create_demo_rust_workspace(&repo, false)?;
    let repo_s = repo.display().to_string();

    // 1. Before lock -> `policy check` fails with `lockfile_missing`.
    let (ok_before, out_before, _) = run_orca(&["policy", "check", "--repo", &repo_s])?;
    assert!(!ok_before);
    let rep_before: serde_json::Value = serde_json::from_str(&out_before)?;
    assert_eq!(rep_before["fresh"], false);
    assert_eq!(rep_before["findings"][0]["kind"], "lockfile_missing");

    // 2. Lock policy -> `policy check` passes (`fresh == true`).
    let (ok_lock, _, err_lock) = run_orca(&["policy", "lock", "--repo", &repo_s])?;
    assert!(ok_lock, "policy lock failed: {err_lock}");
    let (ok_fresh, out_fresh, err_fresh) = run_orca(&["policy", "check", "--repo", &repo_s])?;
    assert!(ok_fresh, "policy check should be fresh right after lock: {err_fresh}");
    let rep_fresh: serde_json::Value = serde_json::from_str(&out_fresh)?;
    assert_eq!(rep_fresh["fresh"], true);

    // 3. Edit `AGENTS.md` -> `policy check` immediately detects `spec_source_modified`!
    fs::write(
        repo.join("AGENTS.md"),
        "# Demo Workspace Rules\n- Updated architectural rule.\n",
    )?;
    let (ok_doc, out_doc, _) = run_orca(&["policy", "check", "--repo", &repo_s])?;
    assert!(!ok_doc, "policy check must fail when AGENTS.md changes");
    let rep_doc: serde_json::Value = serde_json::from_str(&out_doc)?;
    assert_eq!(rep_doc["fresh"], false);
    let kinds_doc: Vec<&str> = rep_doc["findings"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f["kind"].as_str()).collect())
        .unwrap_or_default();
    assert!(kinds_doc.contains(&"spec_source_modified"), "got {kinds_doc:?}");

    // 4. Add a new workspace crate to `Cargo.toml` -> detects `cargo_toml_changed` AND `workspace_members_changed`!
    fs::create_dir_all(repo.join("crates/demo-new/src"))?;
    fs::write(
        repo.join("crates/demo-new/Cargo.toml"),
        "[package]\nname = \"demo-new\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(repo.join("crates/demo-new/src/lib.rs"), "pub fn n() {}\n")?;
    let root_cargo = fs::read_to_string(repo.join("Cargo.toml"))?;
    fs::write(
        repo.join("Cargo.toml"),
        root_cargo.replace(
            "\"crates/demo-app\",",
            "\"crates/demo-app\",\n    \"crates/demo-new\",",
        ),
    )?;
    let (ok_ws, out_ws, _) = run_orca(&["policy", "check", "--repo", &repo_s])?;
    assert!(!ok_ws);
    let rep_ws: serde_json::Value = serde_json::from_str(&out_ws)?;
    let kinds_ws: Vec<&str> = rep_ws["findings"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f["kind"].as_str()).collect())
        .unwrap_or_default();
    assert!(kinds_ws.contains(&"cargo_toml_changed"), "got {kinds_ws:?}");
    assert!(
        kinds_ws.contains(&"workspace_members_changed"),
        "got {kinds_ws:?}"
    );

    // 5. Re-lock restores `fresh == true`.
    let (ok_relock, _, err_relock) = run_orca(&["policy", "lock", "--repo", &repo_s])?;
    assert!(ok_relock, "re-lock failed: {err_relock}");
    let (ok_final, out_final, err_final) = run_orca(&["policy", "check", "--repo", &repo_s])?;
    assert!(ok_final, "policy check after re-lock failed: {err_final}");
    let rep_final: serde_json::Value = serde_json::from_str(&out_final)?;
    assert_eq!(rep_final["fresh"], true);

    Ok(())
}
