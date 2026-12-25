use std::fs;
use std::path::Path;
use std::process::Command;

use orca_substrate::SandboxMode;
use orca_types::{
    AdmissionVerdict, AssumeGuarantee, AssuranceTier, CanonicalSpecIR, ContractIR,
    DEFAULT_HELD_OUT_PREFIX, DEFAULT_REPO_CANONICAL_MD, DEFAULT_REPO_POLICY_TOML,
    DEFAULT_REPO_SPEC_IR_TOML, FrameSpec, ObligationIR, OracleSpec, OrcaError, OrcaResult,
    StageContract, WorkspacePolicy,
};
use orca_verify::{AirlockVerifyRequest, verify_external_worktree};
use tempfile::TempDir;

fn orca_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn git_cmd(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(OrcaError::Io(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn run_orca_with_home(kernel_home: &Path, args: &[&str]) -> OrcaResult<(bool, String, String)> {
    let out = Command::new(orca_bin())
        .env("ORCA_KERNEL_HOME", kernel_home)
        .args(args)
        .output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn create_4tier_demo_workspace(repo: &Path) -> OrcaResult<String> {
    for dir in [
        "crates/demo-core/src",
        "crates/demo-protocol/src",
        "crates/demo-engine/src/rt",
        "crates/demo-session/src",
        "crates/demo-ui-kit/src",
        "crates/demo-workspace/src",
        "crates/demo-app/src",
        "scripts",
        "held_out_tests",
    ] {
        fs::create_dir_all(repo.join(dir))?;
    }

    fs::write(
        repo.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = [
    "crates/demo-core",
    "crates/demo-protocol",
    "crates/demo-engine",
    "crates/demo-session",
    "crates/demo-ui-kit",
    "crates/demo-workspace",
    "crates/demo-app",
]

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
"#,
    )?;

    fs::write(
        repo.join("crates/demo-core/Cargo.toml"),
        "[package]\nname = \"demo-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/demo-core/src/lib.rs"),
        "pub struct SampleRate(pub u32);\n",
    )?;

    fs::write(
        repo.join("crates/demo-protocol/Cargo.toml"),
        "[package]\nname = \"demo-protocol\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-core = { path = \"../demo-core\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-protocol/src/lib.rs"),
        "pub fn rate() -> demo_core::SampleRate { demo_core::SampleRate(48_000) }\n",
    )?;

    fs::write(
        repo.join("crates/demo-engine/Cargo.toml"),
        "[package]\nname = \"demo-engine\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-core = { path = \"../demo-core\" }\ndemo-protocol = { path = \"../demo-protocol\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/src/lib.rs"),
        "pub mod rt;\npub fn boot() -> u32 { demo_protocol::rate().0 }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/src/rt/mod.rs"),
        "pub fn process_frame(sample: f32) -> f32 { sample }\n",
    )?;

    fs::write(
        repo.join("crates/demo-session/Cargo.toml"),
        "[package]\nname = \"demo-session\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-protocol = { path = \"../demo-protocol\" }\ndemo-engine = { path = \"../demo-engine\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-session/src/lib.rs"),
        "pub fn active_rate() -> u32 { demo_engine::boot() }\n",
    )?;

    fs::write(
        repo.join("crates/demo-ui-kit/Cargo.toml"),
        "[package]\nname = \"demo-ui-kit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-protocol = { path = \"../demo-protocol\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-ui-kit/src/lib.rs"),
        "pub fn label() -> u32 { demo_protocol::rate().0 }\n",
    )?;

    fs::write(
        repo.join("crates/demo-workspace/Cargo.toml"),
        "[package]\nname = \"demo-workspace\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-protocol = { path = \"../demo-protocol\" }\ndemo-ui-kit = { path = \"../demo-ui-kit\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-workspace/src/lib.rs"),
        "pub fn render() -> u32 { demo_ui_kit::label() }\n",
    )?;

    fs::write(
        repo.join("crates/demo-app/Cargo.toml"),
        "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-session = { path = \"../demo-session\" }\ndemo-workspace = { path = \"../demo-workspace\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-app/src/main.rs"),
        "fn main() {\n    let _ = demo_session::active_rate();\n    let _ = demo_workspace::render();\n}\n",
    )?;

    fs::write(
        repo.join("AGENTS.md"),
        "# Architecture Rules\n- shared forbids gpui, rusqlite, backend, ui.\n- backend forbids gpui and ui.\n- ui forbids rusqlite and backend.\n- demo-app/src/main.rs <= 150 lines.\n",
    )?;
    fs::write(
        repo.join("scripts/repo-gate.sh"),
        "#!/bin/sh\nset -eu\nif grep -q 'FORBIDDEN_GATE_TOKEN' crates/demo-engine/src/lib.rs; then\n  echo 'repo-gate: FORBIDDEN_GATE_TOKEN detected' >&2\n  exit 1\nfi\necho 'repo-gate: ok'\n",
    )?;
    fs::write(
        repo.join("held_out_tests/check_engine.sh"),
        "#!/bin/sh\ngrep -q 'boot' crates/demo-engine/src/lib.rs\n",
    )?;
    fs::write(repo.join(".gitignore"), "target/\n")?;

    git_cmd(repo, &["init", "-b", "main"])?;
    git_cmd(repo, &["config", "user.email", "phase2@orca-kernel.local"])?;
    git_cmd(repo, &["config", "user.name", "Orca Phase2 Test"])?;
    git_cmd(repo, &["add", "."])?;
    git_cmd(repo, &["commit", "-m", "initial 4-tier workspace"])?;
    git_cmd(repo, &["rev-parse", "HEAD"])
}

fn valid_4tier_spec_ir_toml() -> &'static str {
    r#"schema_version = 1

[meta]
project_name = "demo-studio"
ecosystem = "rust"
raw_sources = ["AGENTS.md", "scripts/repo-gate.sh"]

[[tiers]]
id = "shared"
owner_role = "core"
crates = ["demo-core", "demo-protocol"]
paths = ["Cargo.toml", "AGENTS.md"]
allowed_internal_tiers = ["shared"]
forbidden_external_crates = ["gpui", "rusqlite", "cpal"]
forbidden_internal_tiers = ["backend", "ui", "glue"]
provenance = "AGENTS.md#section-1"

[[tiers]]
id = "backend"
owner_role = "backend"
crates = ["demo-engine", "demo-session"]
allowed_internal_tiers = ["shared", "backend"]
forbidden_external_crates = ["gpui"]
forbidden_internal_tiers = ["ui"]
provenance = "AGENTS.md#section-1"

[[tiers]]
id = "ui"
owner_role = "frontend"
crates = ["demo-ui-kit", "demo-workspace"]
allowed_internal_tiers = ["shared", "ui"]
forbidden_external_crates = ["rusqlite", "cpal"]
forbidden_internal_tiers = ["backend"]
provenance = "AGENTS.md#section-1"

[[tiers]]
id = "glue"
owner_role = "core"
crates = ["demo-app"]
allowed_internal_tiers = ["shared", "backend", "ui"]
provenance = "AGENTS.md#section-1"

[[invariants]]
kind = "entrypoint_limit"
id = "INV-THIN-MAIN"
path_pattern = "crates/demo-app/src/main.rs"
max_lines = 150
severity = "p1"
reason = "thin glue entrypoint"
provenance = "AGENTS.md#section-1"

[[invariants]]
kind = "realtime_zone"
id = "INV-RT-AUDIO"
path_patterns = ["crates/demo-engine/src/rt/**"]
reason = "zero-alloc RT audio zone"
provenance = "AGENTS.md#section-2"

[[verification_gates]]
id = "repo-gate"
command = ["sh", "scripts/repo-gate.sh"]
scope = "stage"
timeout_secs = 60
provenance = "scripts/repo-gate.sh"

[governance]
protected_branches = ["main", "master", "release/*"]
delivery_mode = "local_branch"
require_human_gate = true
required_roles = ["lead", "core", "backend", "frontend", "audit", "ops"]
held_out_prefixes = ["held_out_tests"]
"#
}

#[test]
fn phase2_compiles_4_tier_spec_ir_deterministically_and_tracks_ir_drift() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let repo = tmp.path().join("studio");
    let _ = create_4tier_demo_workspace(&repo)?;

    fs::create_dir_all(repo.join(".orca"))?;
    fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), valid_4tier_spec_ir_toml())?;

    let (ok, stdout, stderr) = run_orca_with_home(
        &kernel_home,
        &["policy", "compile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok, "policy compile failed: stdout={stdout} stderr={stderr}");
    let out: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(out["ratifiable"], true);
    assert_eq!(out["written"], true);
    assert_eq!(out["reconcile"]["hard_conflict_count"], 0);
    assert_eq!(out["reconcile"]["uncovered_reality_count"], 0);
    assert_eq!(out["compiled_counts"]["topology_rules"], 4);
    assert_eq!(out["compiled_counts"]["cargo_boundaries"], 3);
    assert_eq!(out["compiled_counts"]["forbidden_imports"], 3);
    assert_eq!(out["compiled_counts"]["entrypoint_limits"], 1);
    assert_eq!(out["compiled_counts"]["verification_gates"], 1);

    // Inspect compiled `.orca/policy.toml` directly for lowered rules & `crate_name::` CST imports.
    let compiled = WorkspacePolicy::load_from_path(&repo.join(DEFAULT_REPO_POLICY_TOML))?;
    assert_eq!(compiled.project_name, "demo-studio");
    assert_eq!(compiled.verification_gates.len(), 1);
    assert_eq!(compiled.verification_gates[0].id, "repo-gate");
    assert!(
        compiled
            .radar
            .cargo_boundaries
            .iter()
            .any(|b| b.rule_id == "RADAR-DAG-SHARED-BOUNDARY"
                && b.forbidden_crates.contains(&"gpui".to_string())
                && b.forbidden_tiers.contains(&"backend".to_string()))
    );
    let ui_cst = compiled
        .radar
        .forbidden_imports
        .iter()
        .find(|r| r.rule_id == "RADAR-CST-UI-IMPORTS")
        .ok_or_else(|| OrcaError::Internal("missing RADAR-CST-UI-IMPORTS".to_string()))?;
    assert!(ui_cst.forbidden_prefixes.contains(&"demo_engine::".to_string()));
    assert!(ui_cst.forbidden_prefixes.contains(&"demo_session::".to_string()));
    assert!(ui_cst.forbidden_prefixes.contains(&"rusqlite::".to_string()));

    // Verify 1-way `SPEC-CANONICAL.md` header and 1-page `policy-dossier.md`.
    let canonical_md = fs::read_to_string(repo.join(DEFAULT_REPO_CANONICAL_MD))?;
    assert!(canonical_md.starts_with("<!-- AUTO-GENERATED FROM .orca/spec.ir.toml"));
    assert!(canonical_md.contains("`shared`"));
    assert!(canonical_md.contains("`repo-gate`"));

    let dossier_md = fs::read_to_string(repo.join(".orca/state/policy-dossier.md"))?;
    assert!(dossier_md.contains("READY FOR 1-CLICK APPROVAL"));
    assert!(dossier_md.contains("`Q4 HardConflict`: **0**"));

    // Lock policy and confirm `policy readiness` -> `ready_locked` + `policy check` PASS.
    let (ok_lock, _, err_lock) = run_orca_with_home(
        &kernel_home,
        &["policy", "lock", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_lock, "policy lock failed: {err_lock}");

    let (ok_rd, rd_stdout, _) = run_orca_with_home(
        &kernel_home,
        &["policy", "readiness", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_rd);
    let rd: serde_json::Value = serde_json::from_str(&rd_stdout)?;
    assert_eq!(rd["state"], "ready_locked");
    assert_eq!(rd["git_excluded"], true);
    assert_eq!(rd["has_shadow_backup"], true);

    // Mutating 1 byte in `.orca/spec.ir.toml` MUST immediately trigger `spec_ir_modified` drift!
    let orig_ir = fs::read_to_string(repo.join(DEFAULT_REPO_SPEC_IR_TOML))?;
    fs::write(
        repo.join(DEFAULT_REPO_SPEC_IR_TOML),
        format!("{orig_ir}\n# mutated 1 char\n"),
    )?;
    let (ok_chk_ir, chk_ir_out, _) = run_orca_with_home(
        &kernel_home,
        &["policy", "check", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(!ok_chk_ir, "policy check MUST fail on spec.ir.toml drift");
    assert!(chk_ir_out.contains("spec_ir_modified"));

    let (_, rd_drift_out, _) = run_orca_with_home(
        &kernel_home,
        &["policy", "readiness", "--repo", &repo.to_string_lossy()],
    )?;
    let rd_drift: serde_json::Value = serde_json::from_str(&rd_drift_out)?;
    assert_eq!(rd_drift["state"], "drifted");

    // Restore `spec.ir.toml`, mutate 1 byte in `AGENTS.md` -> `spec_source_modified` drift!
    fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), &orig_ir)?;
    fs::write(
        repo.join("AGENTS.md"),
        format!("{}# updated rule\n", fs::read_to_string(repo.join("AGENTS.md"))?),
    )?;
    let (ok_chk_agents, chk_agents_out, _) = run_orca_with_home(
        &kernel_home,
        &["policy", "check", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(!ok_chk_agents, "policy check MUST fail on AGENTS.md drift");
    assert!(chk_agents_out.contains("spec_source_modified"));

    Ok(())
}

#[test]
fn phase2_blocks_self_policy_weakening_attacks_with_q4_hard_conflict() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let repo = tmp.path().join("studio-attack");
    let _ = create_4tier_demo_workspace(&repo)?;

    // First compile a valid policy so we can also prove failed attacks DO NOT overwrite `.orca/policy.toml`.
    fs::create_dir_all(repo.join(".orca"))?;
    fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), valid_4tier_spec_ir_toml())?;
    let (ok_base, _, err_base) = run_orca_with_home(
        &kernel_home,
        &["policy", "compile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_base, "baseline compile failed: {err_base}");
    let good_policy_bytes = fs::read(repo.join(DEFAULT_REPO_POLICY_TOML))?;

    let attacks: &[(&str, &str, &str)] = &[
        (
            "disable_clark_wilson_sod",
            "held_out_prefixes = [\"held_out_tests\"]",
            "held_out_prefixes = [\"held_out_tests\"]\nenforce_clark_wilson_sod = false",
        ),
        (
            "remove_main_protected_branch",
            "protected_branches = [\"main\", \"master\", \"release/*\"]",
            "protected_branches = [\"release/*\"]",
        ),
        (
            "drop_held_out_prefixes",
            "held_out_prefixes = [\"held_out_tests\"]",
            "held_out_prefixes = []",
        ),
        (
            "invalid_owner_role_domain",
            "owner_role = \"backend\"",
            "owner_role = \"domain\"",
        ),
        (
            "remote_delivery_without_human_gate",
            "delivery_mode = \"local_branch\"\nrequire_human_gate = true",
            "delivery_mode = \"pr_review\"\nrequire_human_gate = false",
        ),
    ];

    let expected_rules = [
        "FLOOR-PACK-AXIOMS",
        "FLOOR-PROTECTED-BRANCHES",
        "FLOOR-HELD-OUT-PREFIXES",
        "FLOOR-OWNER-ROLE",
        "FLOOR-HUMAN-GATE",
    ];

    for ((name, needle, replacement), expected_rule) in attacks.iter().zip(expected_rules.iter()) {
        let tampered = valid_4tier_spec_ir_toml().replace(needle, replacement);
        assert_ne!(tampered, valid_4tier_spec_ir_toml(), "attack {name} replacement missed");
        fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), tampered)?;

        let (ok, stdout, _) = run_orca_with_home(
            &kernel_home,
            &["policy", "compile", "--repo", &repo.to_string_lossy()],
        )?;
        assert!(!ok, "attack `{name}` MUST be blocked by TCB policy floor");
        let report: serde_json::Value = serde_json::from_str(&stdout)?;
        assert_eq!(report["ratifiable"], false, "attack `{name}` must not be ratifiable");
        assert_eq!(report["written"], false, "attack `{name}` must not overwrite policy.toml");
        assert!(
            stdout.contains(expected_rule),
            "attack `{name}` expected floor rule `{expected_rule}`, got: {stdout}"
        );
        assert_eq!(
            fs::read(repo.join(DEFAULT_REPO_POLICY_TOML))?,
            good_policy_bytes,
            "existing valid policy.toml MUST remain intact after blocked attack `{name}`"
        );
    }

    Ok(())
}

#[test]
fn phase2_flags_neutral_scaffold_as_q3_and_detects_security_ratchet_downgrade() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let repo = tmp.path().join("studio-ratchet");
    let _ = create_4tier_demo_workspace(&repo)?;

    // 1. Multi-crate neutral scaffold -> Q3 UncoveredReality for all 7 crates + readiness = `unconfigured_scaffold`.
    let (ok_init, _, _) = run_orca_with_home(
        &kernel_home,
        &["policy", "init", "--repo", &repo.to_string_lossy(), "--preset", "neutral"],
    )?;
    assert!(ok_init);

    let (ok_rec, rec_out, _) = run_orca_with_home(
        &kernel_home,
        &["policy", "reconcile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_rec);
    let rec: serde_json::Value = serde_json::from_str(&rec_out)?;
    assert!(
        rec["uncovered_reality_count"].as_u64().unwrap_or(0) >= 7,
        "neutral scaffold on 7-crate repo must mark all crates as Q3 UncoveredReality: {rec_out}"
    );

    let (ok_rd, rd_out, _) = run_orca_with_home(
        &kernel_home,
        &["policy", "readiness", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_rd);
    let rd: serde_json::Value = serde_json::from_str(&rd_out)?;
    assert_eq!(rd["state"], "unconfigured_scaffold");
    assert_eq!(rd["scaffold_only"], true);

    // 2. Compile strict 4-tier spec, then re-compile a loosened spec -> Monotonic Security Ratchet flags downgrades!
    fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), valid_4tier_spec_ir_toml())?;
    let (ok_strict, _, err_strict) = run_orca_with_home(
        &kernel_home,
        &["policy", "compile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_strict, "strict compile failed: {err_strict}");

    let loosened = valid_4tier_spec_ir_toml()
        .replace("max_lines = 150", "max_lines = 300")
        .replace("require_human_gate = true", "require_human_gate = false");
    fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), loosened)?;

    let (ok_loose, loose_out, err_loose) = run_orca_with_home(
        &kernel_home,
        &["policy", "compile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_loose, "local_branch ratchet test compile failed: {err_loose}");
    let loose_json: serde_json::Value = serde_json::from_str(&loose_out)?;
    let downgrades = loose_json["security_downgrades"]
        .as_array()
        .ok_or_else(|| OrcaError::Internal("missing security_downgrades array".to_string()))?;
    assert!(
        downgrades.len() >= 2,
        "expected >= 2 security downgrade warnings (entrypoint_limit + require_human_gate), got: {loose_out}"
    );
    let dossier = fs::read_to_string(repo.join(".orca/state/policy-dossier.md"))?;
    assert!(dossier.contains("SECURITY RATCHET DOWNGRADE DETECTED"));
    assert!(dossier.contains("delivery.require_human_gate"));

    Ok(())
}

#[tokio::test]
async fn phase2_airlock_executes_compiled_stage_verification_gates() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let repo = tmp.path().join("studio-airlock");
    let wt_dir = tmp.path().join("wt-engine");
    let base_sha = create_4tier_demo_workspace(&repo)?;

    fs::create_dir_all(repo.join(".orca"))?;
    fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), valid_4tier_spec_ir_toml())?;
    let (ok_comp, _, err_comp) = run_orca_with_home(
        &kernel_home,
        &["policy", "compile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_comp, "compile failed: {err_comp}");
    let (ok_lock, _, err_lock) = run_orca_with_home(
        &kernel_home,
        &["policy", "lock", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_lock, "lock failed: {err_lock}");
    let policy = WorkspacePolicy::load_from_path(&repo.join(DEFAULT_REPO_POLICY_TOML))?;

    git_cmd(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "worker-p2-gate",
            &wt_dir.to_string_lossy(),
            &base_sha,
        ],
    )?;

    let stage = StageContract {
        stage_id: "stage-engine".to_string(),
        wave_index: 0,
        crate_name: "demo-engine".to_string(),
        objective: "Update demo-engine boot()".to_string(),
        frame: FrameSpec::new(
            vec!["crates/demo-engine".to_string()],
            vec!["crates/demo-engine".to_string()],
            vec!["crates/demo-ui-kit".to_string()],
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
        )?,
        assume_guarantee: AssumeGuarantee {
            assumes: vec!["clean base".to_string()],
            guarantees: vec!["repo-gate passes".to_string()],
        },
        obligations: vec![ObligationIR {
            obligation_id: "obl-ho".to_string(),
            description: "held-out engine check".to_string(),
            oracle_id: "orc-ho".to_string(),
            required: true,
        }],
        oracles: vec![OracleSpec {
            oracle_id: "orc-ho".to_string(),
            command: vec!["sh".to_string(), "held_out_tests/check_engine.sh".to_string()],
            timeout_secs: 15,
            is_held_out: true,
        }],
        tier: AssuranceTier::Tier2Standard,
    };
    let contract = ContractIR::new(
        "slice-p2-gate".to_string(),
        1,
        base_sha.clone(),
        vec![stage],
    )?;

    // 1. Clean edit -> stage verification gate (`scripts/repo-gate.sh`) runs inside CoW Slot & PASSES!
    fs::write(
        wt_dir.join("crates/demo-engine/src/lib.rs"),
        "pub mod rt;\npub fn boot() -> u32 { demo_protocol::rate().0 + 1 }\n",
    )?;
    let req = AirlockVerifyRequest {
        main_repo: repo.clone(),
        worktree_root: wt_dir.clone(),
        run_id: "run-p2-ok".to_string(),
        stage_id: "stage-engine".to_string(),
        base_sha: base_sha.clone(),
        contract: contract.clone(),
        policy: policy.clone(),
        sandbox_mode: SandboxMode::TransactionalAirlock,
        run_mutation: false,
        max_mutants_per_file: 1,
        state_dir: None,
    };
    let report_ok = verify_external_worktree(&req).await?;
    assert_eq!(
        report_ok.verdict,
        AdmissionVerdict::Admitted,
        "expected Admitted: {:?}",
        report_ok.rejection_reasons
    );
    assert!(
        report_ok
            .oracle_results
            .iter()
            .any(|ev| ev.oracle_id == "gate:repo-gate" && ev.passed),
        "expected gate:repo-gate evidence in Airlock report"
    );

    // 2. Edit violating `scripts/repo-gate.sh` -> Airlock REJECTS even though held-out oracle passed!
    fs::write(
        wt_dir.join("crates/demo-engine/src/lib.rs"),
        "pub mod rt;\n// FORBIDDEN_GATE_TOKEN\npub fn boot() -> u32 { demo_protocol::rate().0 }\n",
    )?;
    let report_bad = verify_external_worktree(&req).await?;
    assert_eq!(report_bad.verdict, AdmissionVerdict::RejectedHeldOutFailed);
    assert!(report_bad.assurance_receipt.is_none());
    assert!(
        report_bad
            .audit_findings
            .iter()
            .any(|f| f.finding_id == "airlock-gate-repo-gate"),
        "expected airlock-gate-repo-gate P0 finding: {:?}",
        report_bad.audit_findings
    );

    Ok(())
}

#[test]
fn phase2_schema_spec_ir_and_readiness_write_facts() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let repo = tmp.path().join("studio-fresh");
    let _ = create_4tier_demo_workspace(&repo)?;

    // 1. `policy schema --spec-ir --example` returns Draft 2020-12 schema + valid CanonicalSpecIR example.
    let (ok_sc, sc_out, sc_err) = run_orca_with_home(
        &kernel_home,
        &["policy", "schema", "--spec-ir", "--example"],
    )?;
    assert!(ok_sc, "policy schema --spec-ir failed: {sc_err}");
    let sc_json: serde_json::Value = serde_json::from_str(&sc_out)?;
    assert_eq!(sc_json["kind"], "spec-ir");
    assert!(sc_json["schema"]["properties"]["tiers"].is_object());
    let roundtrip: CanonicalSpecIR = serde_json::from_value(sc_json["example"].clone())?;
    assert_eq!(roundtrip.schema_version, 1);

    // 2. `policy readiness --write-facts` on fresh repo -> `missing_policy`, excludes `.orca/`, writes `policy-facts.json`.
    let (ok_rd, rd_out, rd_err) = run_orca_with_home(
        &kernel_home,
        &[
            "policy",
            "readiness",
            "--repo",
            &repo.to_string_lossy(),
            "--write-facts",
        ],
    )?;
    assert!(ok_rd, "policy readiness --write-facts failed: {rd_err}");
    let rd_json: serde_json::Value = serde_json::from_str(&rd_out)?;
    assert_eq!(rd_json["state"], "missing_policy");
    assert_eq!(rd_json["git_excluded"], true);
    assert!(repo.join(".orca/state/policy-facts.json").is_file());

    Ok(())
}
