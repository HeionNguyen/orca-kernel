use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_engine::KernelEngine;
use orca_kernel::{
    AutoDiscoverConfig, AutoDiscoverMcpHandler, connect_ocap_duplex_client, format_role_marker,
};
use orca_types::{
    AssumeGuarantee, AssuranceTier, BarrierPolicy, BarrierStatus, ContractIR,
    DEFAULT_HELD_OUT_PREFIX, DEFAULT_REPO_CANONICAL_MD, DEFAULT_REPO_SPEC_IR_TOML, FrameSpec,
    ObligationIR, OracleSpec, OrcaError, OrcaResult, StageContract, now_epoch_ms,
};
use rmcp::model::CallToolRequestParams;
use serde_json::json;
use tempfile::TempDir;

fn orca_kernel_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> OrcaResult<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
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

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) -> OrcaResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body)?;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

fn tool_req(name: &'static str, val: serde_json::Value) -> CallToolRequestParams {
    let req = CallToolRequestParams::new(name);
    match val {
        serde_json::Value::Object(map) => req.with_arguments(map),
        _ => req,
    }
}

fn parse_tool_json(res: &rmcp::model::CallToolResult) -> OrcaResult<serde_json::Value> {
    let text = res
        .content
        .first()
        .and_then(|b| b.as_text())
        .map(|t| t.text.as_str())
        .ok_or_else(|| OrcaError::Internal("expected text block in MCP CallToolResult".into()))?;
    Ok(serde_json::from_str(text)?)
}

fn run_orca_with_env(
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> OrcaResult<(bool, String, String)> {
    let mut cmd = Command::new(orca_kernel_bin());
    cmd.args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[test]
fn v010_cli_schema_help_doctor_path_check_and_botpacks_hygiene() -> OrcaResult<()> {
    // 1. Version & `schema --help` / `schema spec-ir --example`
    let (ok_ver, ver_out, ver_err) = run_orca_with_env(&["--version"], &[])?;
    assert!(ok_ver, "--version failed: {ver_err}");
    assert!(
        ver_out.contains("0.10.0"),
        "expected version 0.10.0, got: {ver_out}"
    );

    let (ok_help, help_out, help_err) = run_orca_with_env(&["schema", "--help"], &[])?;
    assert!(ok_help, "schema --help failed: {help_err}");
    assert!(
        help_out.contains("spec-ir"),
        "schema --help must list `spec-ir`, got: {help_out}"
    );

    let (ok_ex, ex_out, ex_err) =
        run_orca_with_env(&["schema", "spec-ir", "--example"], &[])?;
    assert!(ok_ex, "schema spec-ir --example failed: {ex_err}");
    let ex_json: serde_json::Value = serde_json::from_str(&ex_out)?;
    let gates = ex_json["example"]["verification_gates"]
        .as_array()
        .ok_or_else(|| OrcaError::Internal("expected example.verification_gates array".into()))?;
    assert!(
        gates.iter().any(|g| g["scope"] == "stage" && g["id"] == "repo-gate"),
        "example spec-ir must include stage-scoped repo-gate: {ex_out}"
    );
    assert!(
        gates
            .iter()
            .any(|g| g["scope"] == "wave" && g["id"] == "cargo-clippy-workspace"),
        "example spec-ir must include wave-scoped cargo-clippy-workspace: {ex_out}"
    );

    // 2. `doctor` PATH check against default `$HOME/.orca/kernel`:
    //    Warn when `orca-kernel` is absent from PATH, Pass once symlinked onto PATH.
    let tmp = TempDir::new()?;
    let fake_home = tmp.path().join("fake-home");
    let default_kh = fake_home.join(".orca/kernel");
    fs::create_dir_all(default_kh.join("bin"))?;
    fs::copy(orca_kernel_bin(), default_kh.join("bin/orca-kernel"))?;
    copy_dir_recursive(&workspace_root().join("bot-packs"), &default_kh.join("packs"))?;

    let empty_bin_dir = tmp.path().join("empty-bin");
    fs::create_dir_all(&empty_bin_dir)?;
    let home_str = fake_home.to_string_lossy().into_owned();
    let empty_path_str = empty_bin_dir.to_string_lossy().into_owned();

    let (_ok_doc_warn, doc_warn_out, _doc_warn_err) = run_orca_with_env(
        &["doctor", "--format", "json"],
        &[("HOME", &home_str), ("PATH", &empty_path_str)],
    )?;
    let doc_warn: serde_json::Value = serde_json::from_str(&doc_warn_out)?;
    let kh_warn = doc_warn["checks"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["id"] == "kernel_home"))
        .ok_or_else(|| OrcaError::Internal("missing kernel_home check".into()))?;
    assert_eq!(
        kh_warn["status"], "warn",
        "expected kernel_home warn when orca-kernel is missing from PATH: {kh_warn}"
    );
    assert!(
        kh_warn["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("not on PATH"),
        "expected PATH warning detail, got: {kh_warn}"
    );

    // Now symlink into `$HOME/.cargo/bin/orca-kernel` and put it on PATH
    let cargo_bin_dir = fake_home.join(".cargo/bin");
    fs::create_dir_all(&cargo_bin_dir)?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        default_kh.join("bin/orca-kernel"),
        cargo_bin_dir.join("orca-kernel"),
    )?;
    let linked_path_str = format!("{}:{}", cargo_bin_dir.display(), empty_bin_dir.display());
    let (_ok_doc_pass, doc_pass_out, _doc_pass_err) = run_orca_with_env(
        &["doctor", "--format", "json"],
        &[("HOME", &home_str), ("PATH", &linked_path_str)],
    )?;
    let doc_pass: serde_json::Value = serde_json::from_str(&doc_pass_out)?;
    let kh_pass = doc_pass["checks"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["id"] == "kernel_home"))
        .ok_or_else(|| OrcaError::Internal("missing kernel_home check".into()))?;
    assert_eq!(
        kh_pass["status"], "pass",
        "expected kernel_home pass when orca-kernel is on PATH: {kh_pass}"
    );
    assert!(
        kh_pass["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("on PATH"),
        "expected on PATH detail, got: {kh_pass}"
    );

    // 3. `validate-packs` passes all 5 formal axioms with 0 advisories, and zero obsolete v0.7.0 commands remain.
    let packs_dir = workspace_root().join("bot-packs");
    let (ok_vp, vp_out, vp_err) = run_orca_with_env(
        &["validate-packs", "--dir", &packs_dir.to_string_lossy()],
        &[],
    )?;
    assert!(ok_vp, "validate-packs failed: {vp_out}\n{vp_err}");
    let vp_json: serde_json::Value = serde_json::from_str(&vp_out)?;
    assert_eq!(vp_json["total_packs"], 6, "expected 6 validated packs: {vp_out}");
    for axiom in [
        "clark_wilson_sod",
        "oracle_secrecy",
        "irreversible_human_gate",
        "domain_tier_disjointness",
        "surface_completeness",
    ] {
        assert_eq!(
            vp_json["axiom_checks"][axiom], true,
            "axiom `{axiom}` must be true: {vp_out}"
        );
    }
    assert_eq!(
        vp_json["advisories"].as_array().map(Vec::len),
        Some(0),
        "validate-packs must have 0 advisories: {vp_out}"
    );

    for role in ["lead", "core", "backend", "frontend"] {
        let role_skills = packs_dir.join(role).join("skills");
        let mut stack = vec![role_skills];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let p = entry.path();
                if entry.file_type()?.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|e| e.to_str()) == Some("md") {
                    let body = fs::read_to_string(&p)?;
                    for legacy in ["slot provision", "slot exec", "slot commit", "mint-receipt"] {
                        assert!(
                            !body.contains(legacy),
                            "obsolete v0.7.0 command `{legacy}` found in {}",
                            p.display()
                        );
                    }
                }
            }
        }
    }

    for role in ["core", "backend", "frontend", "audit"] {
        let role_dir = packs_dir.join(role).join("skills");
        let mut combined = String::new();
        let mut stack = vec![role_dir];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let p = entry.path();
                if entry.file_type()?.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|e| e.to_str()) == Some("md") {
                    combined.push_str(&fs::read_to_string(&p)?);
                }
            }
        }
        assert!(
            combined.contains("stage bind"),
            "role `{role}` skill pack must document native `stage bind`"
        );
    }

    Ok(())
}

#[tokio::test]
async fn v010_full_lifecycle_e2e_airlock_sccache_mcp_slowstart_and_ops_sod() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("demo-ws");
    let wt_rt = tmp.path().join("wt-demo-rt");
    let fake_bot_dir = tmp.path().join("bot-lead");
    let poisoned_cargo_home = tmp.path().join("poisoned-cargo-home");
    let ledger_path = main_repo.join(".orca/state/kernel.sqlite");

    // 1. Seed a real Rust multi-crate repo with normative + reference docs, RT processor, and repo-gate
    fs::create_dir_all(main_repo.join("crates/demo-proto/src"))?;
    fs::create_dir_all(main_repo.join("crates/demo-rt/src/rt"))?;
    fs::create_dir_all(main_repo.join("docs/refs"))?;
    fs::create_dir_all(main_repo.join("scripts"))?;
    fs::create_dir_all(main_repo.join("held_out_tests"))?;
    fs::create_dir_all(&poisoned_cargo_home)?;
    fs::create_dir_all(&fake_bot_dir)?;

    // Poison host CARGO_HOME/config.toml with a non-existent sccache wrapper to prove
    // HermeticBuildEnv::for_slot blanks RUSTC_WRAPPER & CARGO_BUILD_RUSTC_WRAPPER offline.
    fs::write(
        poisoned_cargo_home.join("config.toml"),
        "[build]\nrustc-wrapper = \"/nonexistent/sccache\"\n",
    )?;

    fs::write(
        main_repo.join("AGENTS.md"),
        "# Demo Constitutional Rules\n\n## Layer Partition\n- shared: demo-proto\n- backend: demo-rt\n",
    )?;
    fs::write(
        main_repo.join("docs/arch.md"),
        "# System Architecture\n\n## Realtime Guarantees\nLock-free atomic counters only.\n",
    )?;
    fs::write(
        main_repo.join("docs/refs/external-crate-notes.md"),
        "# Reference Notes\n\n## API Details\nExternal library reference prose.\n",
    )?;
    fs::write(
        main_repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/demo-proto\", \"crates/demo-rt\"]\n",
    )?;
    fs::write(
        main_repo.join("crates/demo-proto/Cargo.toml"),
        "[package]\nname = \"demo-proto\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        main_repo.join("crates/demo-proto/src/lib.rs"),
        "pub const SAMPLE_RATE: u32 = 48_000;\n",
    )?;
    fs::write(
        main_repo.join("crates/demo-rt/Cargo.toml"),
        "[package]\nname = \"demo-rt\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\n",
    )?;
    fs::write(
        main_repo.join("crates/demo-rt/src/lib.rs"),
        "pub mod rt;\n",
    )?;
    fs::write(
        main_repo.join("crates/demo-rt/src/rt/mod.rs"),
        "pub mod processor;\n",
    )?;
    fs::write(
        main_repo.join("crates/demo-rt/src/rt/processor.rs"),
        r#"use std::sync::atomic::{AtomicU64, Ordering};

pub struct RtClock {
    clock: AtomicU64,
}

impl RtClock {
    pub const fn new() -> Self {
        Self { clock: AtomicU64::new(0) }
    }

    pub fn advance(&self, frames: u64) -> u64 {
        self.clock.fetch_add(frames, Ordering::Relaxed)
    }
}
"#,
    )?;
    #[cfg(unix)]
    write_executable_script(
        &main_repo.join("scripts/repo-gate.sh"),
        "#!/bin/sh\nset -eu\ntest -f Cargo.toml\n",
    )?;
    #[cfg(unix)]
    write_executable_script(
        &main_repo.join("held_out_tests/check_rt.sh"),
        "#!/bin/sh\nset -eu\ngrep -q 'pub fn ticks' crates/demo-rt/src/rt/processor.rs\n",
    )?;

    let lock_status = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&main_repo)
        .status()?;
    assert!(lock_status.success(), "cargo generate-lockfile --offline failed");

    git_cmd(&main_repo, &["init", "-b", "main"])?;
    git_cmd(&main_repo, &["config", "user.email", "test@example.com"])?;
    git_cmd(&main_repo, &["config", "user.name", "Test Bot"])?;
    git_cmd(&main_repo, &["add", "."])?;
    git_cmd(&main_repo, &["commit", "-m", "init demo-ws"])?;
    let base_sha = git_cmd(&main_repo, &["rev-parse", "HEAD"])?;

    // 2. Zero-touch `run start` -> PolicySyncing (`target_role = "core"`, no publish-gate/policy lock)
    //    and verify Primary-Normative vs Reference-Doc classification + `L<n>:` headings.
    let (ok_start, start_out, start_err) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v010",
            "run",
            "start",
            "--repo",
            &main_repo.to_string_lossy(),
            "--intent",
            "Add RT monotonic counter",
        ],
        &[],
    )?;
    assert!(ok_start, "run start failed: {start_out}\n{start_err}");
    let start_json: serde_json::Value = serde_json::from_str(&start_out)?;
    assert_eq!(start_json["current_state"], "policy_syncing");
    assert_eq!(start_json["target_role"], "core");
    let core_cmds = start_json["suggested_commands"]
        .as_array()
        .ok_or_else(|| OrcaError::Internal("expected suggested_commands array".into()))?;
    assert!(
        core_cmds
            .iter()
            .all(|c| !c.as_str().unwrap_or_default().contains("policy lock")
                && !c.as_str().unwrap_or_default().contains("publish-gate")),
        "@core PolicySyncing must NOT be handed publish-gate or policy lock: {start_out}"
    );

    let facts_json: serde_json::Value = serde_json::from_str(&fs::read_to_string(
        main_repo.join(".orca/state/policy-facts.json"),
    )?)?;
    let docs = facts_json["normative_docs"]
        .as_array()
        .ok_or_else(|| OrcaError::Internal("expected normative_docs array".into()))?;
    let agents_doc = docs
        .iter()
        .find(|d| d["rel_path"] == "AGENTS.md")
        .ok_or_else(|| OrcaError::Internal("missing AGENTS.md in policy-facts".into()))?;
    assert_eq!(agents_doc["kind"], "primary_normative");
    assert!(
        agents_doc["headings"][0]
            .as_str()
            .unwrap_or_default()
            .starts_with("L1:"),
        "expected 1-based line prefix L1: in headings, got: {agents_doc}"
    );
    let ref_doc = docs
        .iter()
        .find(|d| d["rel_path"] == "docs/arch.md")
        .ok_or_else(|| OrcaError::Internal("missing reference doc in policy-facts".into()))?;
    assert_eq!(ref_doc["kind"], "reference_doc");
    assert!(
        ref_doc["headings"][0]
            .as_str()
            .unwrap_or_default()
            .starts_with("L1:"),
        "expected 1-based line prefix L1: in reference_doc headings, got: {ref_doc}"
    );

    // 3. Author `.orca/spec.ir.toml` (with overlapping crates + crate_patterns to verify deduplication),
    //    compile policy, confirm deterministic handoff to `@ops`, lock, and advance to `bootstrapped`.
    fs::write(
        main_repo.join(DEFAULT_REPO_SPEC_IR_TOML),
        r#"schema_version = 1

[meta]
project_name = "demo-ws"
ecosystem = "rust"
raw_sources = ["AGENTS.md", "docs/arch.md", "scripts/repo-gate.sh"]

[[tiers]]
id = "shared"
owner_role = "core"
crates = ["demo-proto"]
crate_patterns = ["demo-proto", "*-proto"]
paths = ["Cargo.toml", "AGENTS.md", "docs/**"]
allowed_internal_tiers = ["shared"]
forbidden_external_crates = []
forbidden_internal_tiers = ["backend"]
provenance = "AGENTS.md#L3"

[[tiers]]
id = "backend"
owner_role = "backend"
crates = ["demo-rt"]
crate_patterns = ["demo-rt"]
paths = ["crates/demo-rt/**"]
allowed_internal_tiers = ["shared", "backend"]
forbidden_external_crates = []
forbidden_internal_tiers = []
provenance = "AGENTS.md#L4"

[[invariants]]
kind = "realtime_zone"
id = "INV-RT-LOCKFREE"
path_patterns = ["crates/demo-rt/src/rt/**"]
reason = "RT callback thread must avoid heap allocations and blocking locks"
provenance = "docs/arch.md#L3"

[[verification_gates]]
id = "repo-gate"
command = ["sh", "scripts/repo-gate.sh"]
scope = "stage"
timeout_secs = 30
provenance = "scripts/repo-gate.sh"
"#,
    )?;

    let (ok_comp, comp_out, comp_err) = run_orca_with_env(
        &["policy", "compile", "--repo", &main_repo.to_string_lossy()],
        &[],
    )?;
    assert!(ok_comp, "policy compile failed: {comp_out}\n{comp_err}");
    let canonical_md = fs::read_to_string(main_repo.join(DEFAULT_REPO_CANONICAL_MD))?;
    assert!(
        !canonical_md.contains("`demo-proto`, `demo-proto`"),
        "SPEC-CANONICAL.md must deduplicate crates and crate_patterns: {canonical_md}"
    );

    let (ok_next, next_out, next_err) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v010",
            "run",
            "next",
            "--repo",
            &main_repo.to_string_lossy(),
        ],
        &[],
    )?;
    assert!(ok_next, "run next after compile failed: {next_out}\n{next_err}");
    let next_json: serde_json::Value = serde_json::from_str(&next_out)?;
    assert_eq!(
        next_json["target_role"], "ops",
        "compiled policy awaiting lock must hand off deterministically to @ops: {next_out}"
    );

    let (ok_lock, _, lock_err) = run_orca_with_env(
        &["policy", "lock", "--repo", &main_repo.to_string_lossy()],
        &[],
    )?;
    assert!(ok_lock, "policy lock failed: {lock_err}");

    let (ok_boot, _, boot_err) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v010",
            "run",
            "advance",
            "--repo",
            &main_repo.to_string_lossy(),
            "--state",
            "bootstrapped",
        ],
        &[],
    )?;
    assert!(ok_boot, "run advance bootstrapped failed: {boot_err}");

    // 4. Index `base.facts.db`, check RFC 5681 Slow-Start AIMD (`current_cap == 2`), and check `dispatch-spec`.
    let (ok_idx, _, idx_err) = run_orca_with_env(
        &["index", "--repo", &main_repo.to_string_lossy()],
        &[],
    )?;
    assert!(ok_idx, "index failed: {idx_err}");

    let (ok_sched, sched_out, sched_err) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "schedule",
            "status",
            "--repo",
            &main_repo.to_string_lossy(),
            "--domain",
            "llm-default",
        ],
        &[],
    )?;
    assert!(ok_sched, "schedule status failed: {sched_err}");
    let sched_json: serde_json::Value = serde_json::from_str(&sched_out)?;
    assert_eq!(
        sched_json["capacity"]["current_cap"], 2,
        "RFC 5681 Slow Start must initialize AIMD current_cap to 2: {sched_out}"
    );

    let stage = StageContract {
        stage_id: "stage-rt".to_string(),
        wave_index: 0,
        crate_name: "demo-rt".to_string(),
        objective: "Add monotonic ticks() counter to RtClock".to_string(),
        frame: FrameSpec::new(
            vec!["crates/demo-rt".to_string()],
            vec!["crates/demo-rt".to_string()],
            vec!["crates/demo-proto".to_string()],
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
        )?,
        assume_guarantee: AssumeGuarantee {
            assumes: vec!["clean base".to_string()],
            guarantees: vec!["ticks() returns monotonic count with zero RT allocations".to_string()],
        },
        obligations: vec![
            ObligationIR {
                obligation_id: "obl-cargo".to_string(),
                description: "offline cargo check passes despite poisoned sccache config".to_string(),
                oracle_id: "orc-cargo".to_string(),
                required: true,
            },
            ObligationIR {
                obligation_id: "obl-ho".to_string(),
                description: "held-out check verifies ticks()".to_string(),
                oracle_id: "orc-ho".to_string(),
                required: true,
            },
        ],
        oracles: vec![
            OracleSpec {
                oracle_id: "orc-cargo".to_string(),
                command: vec![
                    "cargo".to_string(),
                    "check".to_string(),
                    "--offline".to_string(),
                    "--locked".to_string(),
                    "-p".to_string(),
                    "demo-rt".to_string(),
                ],
                timeout_secs: 60,
                is_held_out: false,
            },
            OracleSpec {
                oracle_id: "orc-ho".to_string(),
                command: vec!["sh".to_string(), "held_out_tests/check_rt.sh".to_string()],
                timeout_secs: 15,
                is_held_out: true,
            },
        ],
        tier: AssuranceTier::Tier2Standard,
    };
    let contract = ContractIR::new("slice-v010-e2e".to_string(), 1, base_sha.clone(), vec![stage])?;
    let contract_path = tmp.path().join("contract.ir.json");
    fs::write(&contract_path, serde_json::to_vec_pretty(&contract)?)?;

    let (ok_disp, disp_out, disp_err) = run_orca_with_env(
        &[
            "dispatch-spec",
            "--repo",
            &main_repo.to_string_lossy(),
            "--contract",
            &contract_path.to_string_lossy(),
            "--wave",
            "0",
        ],
        &[],
    )?;
    assert!(ok_disp, "dispatch-spec failed: {disp_err}");
    assert!(disp_out.contains("stage bind"), "dispatch-spec must emit stage bind: {disp_out}");
    assert!(
        disp_out.contains("verify-worktree"),
        "dispatch-spec must emit verify-worktree: {disp_out}"
    );
    assert!(
        disp_out.contains("stage unbind"),
        "dispatch-spec must emit stage unbind: {disp_out}"
    );
    for obsolete in ["slot provision", "mint-receipt", "barrier settle"] {
        assert!(
            !disp_out.contains(obsolete),
            "dispatch-spec must NOT emit obsolete `{obsolete}`: {disp_out}"
        );
    }

    // 5. Linked `git worktree` -> `stage bind` -> Live Host MCP (ControlBot cross-repo lens + Worker worktree lens & surgical edit_in_frame)
    git_cmd(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "worker-v010-rt",
            &wt_rt.to_string_lossy(),
            &base_sha,
        ],
    )?;

    let engine = KernelEngine::open(&ledger_path)?;
    engine.open_wave_barrier("bar-w0", "run-v010", 0, 1, BarrierPolicy::AllMustPass)?;
    engine.enqueue_task("task-rt", "run-v010", "bar-w0", "worker", 10, 3)?;
    assert!(engine.dispatch_next_ready("worker", now_epoch_ms())?.is_some());

    let (ok_bind, _, err_bind) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v010",
            "stage",
            "bind",
            "--repo",
            &main_repo.to_string_lossy(),
            "--worktree",
            &wt_rt.to_string_lossy(),
            "--stage",
            "stage-rt",
            "--pack",
            "backend",
            "--base-sha",
            &base_sha,
            "--write-footprint",
            "crates/demo-rt",
            "--attempt",
            "1",
            "--bot-item",
            "1",
        ],
        &[],
    )?;
    assert!(ok_bind, "stage bind failed: {err_bind}");

    // 5a. Control Bot MCP: cross-repo `lens(repo=...)` works and `verify` is stripped
    fs::write(
        fake_bot_dir.join("bot.json"),
        serde_json::to_vec_pretty(&json!({"id": "b-lead", "name": "lead"}))?,
    )?;
    fs::write(
        fake_bot_dir.join("SOUL.md"),
        format!("# Lead\n{}\n", format_role_marker("lead")),
    )?;
    let packs_dir = workspace_root().join("bot-packs");
    let ctrl_handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: fake_bot_dir.clone(),
        packs_dir: packs_dir.clone(),
        strict_kernel: false,
        explicit_policy: None,
    });
    let ctrl_client = connect_ocap_duplex_client(ctrl_handler, "v010-e2e-lead").await?;
    let ctrl_tools = ctrl_client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Io(e.to_string()))?;
    assert!(
        !ctrl_tools.iter().any(|t| t.name == "verify"),
        "ControlBot MCP must NOT expose repo-unbound `verify`"
    );
    let ctrl_lens_res = ctrl_client
        .peer()
        .call_tool(tool_req(
            "lens",
            json!({
                "repo": main_repo.to_string_lossy(),
                "mode": "skeleton",
                "rel_path": "crates/demo-rt/src/rt/processor.rs"
            }),
        ))
        .await
        .map_err(|e| OrcaError::Io(e.to_string()))?;
    assert_ne!(ctrl_lens_res.is_error, Some(true));
    let ctrl_lens_json = parse_tool_json(&ctrl_lens_res)?;
    assert!(
        ctrl_lens_json
            .to_string()
            .contains("RtClock"),
        "ControlBot cross-repo lens must inspect RtClock: {ctrl_lens_json}"
    );
    let _ = ctrl_client.cancel().await;

    // 5b. Worker MCP inside linked worktree: auto-resolves `main_repo/.orca/state/base.facts.db`
    //     and applies surgical `edit_in_frame` adding monotonic RT `fetch_add` / `load` with 0 Radar findings.
    let worker_handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: wt_rt.clone(),
        packs_dir,
        strict_kernel: false,
        explicit_policy: None,
    });
    let worker_client = connect_ocap_duplex_client(worker_handler, "v010-e2e-worker").await?;
    let worker_lens = worker_client
        .peer()
        .call_tool(tool_req(
            "lens",
            json!({
                "mode": "skeleton",
                "rel_path": "crates/demo-rt/src/rt/processor.rs"
            }),
        ))
        .await
        .map_err(|e| OrcaError::Io(e.to_string()))?;
    assert_ne!(
        worker_lens.is_error,
        Some(true),
        "Worker worktree lens must resolve main_repo/.orca/state/base.facts.db"
    );

    let edit_res = worker_client
        .peer()
        .call_tool(tool_req(
            "edit_in_frame",
            json!({
                "rel_path": "crates/demo-rt/src/rt/processor.rs",
                "edits": [{
                    "old_text": "    pub fn advance(&self, frames: u64) -> u64 {\n        self.clock.fetch_add(frames, Ordering::Relaxed)\n    }\n}",
                    "new_text": "    pub fn advance(&self, frames: u64) -> u64 {\n        self.clock.fetch_add(frames, Ordering::Relaxed)\n    }\n\n    pub fn ticks(&self) -> u64 {\n        self.clock.load(Ordering::Acquire)\n    }\n}"
                }]
            }),
        ))
        .await
        .map_err(|e| OrcaError::Io(e.to_string()))?;
    assert_ne!(edit_res.is_error, Some(true), "surgical edit_in_frame failed: {edit_res:?}");
    let edit_json = parse_tool_json(&edit_res)?;
    assert_eq!(edit_json["edits_applied"], 1);
    assert_eq!(edit_json["radar_blocking_count"], 0);
    assert_eq!(
        edit_json["radar_feedback"].as_array().map(Vec::len),
        Some(0),
        "RT monotonic clock.fetch_add/load must produce ZERO Radar false positives: {edit_json}"
    );
    let _ = worker_client.cancel().await;

    // 6. TCB Airlock `verify-worktree` under poisoned `CARGO_HOME` (`rustc-wrapper = "/nonexistent/sccache"`):
    //    MUST bypass sccache offline, execute `cargo check --offline -p demo-rt` + `repo-gate` + held-out oracle,
    //    and return ADMITTED with 0 Radar findings -> `stage unbind` -> `wave integrate`!
    let receipt_path = tmp.path().join("receipt-rt.json");
    let cargo_home_str = poisoned_cargo_home.to_string_lossy().into_owned();
    let (ok_ver, ver_out, ver_err) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v010",
            "verify-worktree",
            "--repo",
            &main_repo.to_string_lossy(),
            "--worktree",
            &wt_rt.to_string_lossy(),
            "--stage",
            "stage-rt",
            "--contract",
            &contract_path.to_string_lossy(),
            "--base-sha",
            &base_sha,
            "--task-id",
            "task-rt",
            "--receipt-out",
            &receipt_path.to_string_lossy(),
        ],
        &[
            ("CARGO_HOME", &cargo_home_str),
            ("RUSTC_WRAPPER", "/nonexistent/sccache"),
        ],
    )?;
    assert!(
        ok_ver,
        "verify-worktree must pass offline despite poisoned sccache wrapper: stdout={ver_out}\nstderr={ver_err}"
    );
    assert!(
        ver_out.contains("gate:repo-gate"),
        "verify-worktree must execute stage-scoped repo-gate: {ver_out}"
    );
    assert_eq!(engine.get_barrier("bar-w0")?.status, BarrierStatus::Fired);

    let (ok_unbind, _, err_unbind) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v010",
            "stage",
            "unbind",
            "--worktree",
            &wt_rt.to_string_lossy(),
            "--dispatch-key",
            "run-v010:stage-rt:1",
        ],
        &[],
    )?;
    assert!(ok_unbind, "stage unbind failed: {err_unbind}");

    let (ok_wave, wave_out, wave_err) = run_orca_with_env(
        &[
            "--run-id",
            "run-v010",
            "wave",
            "integrate",
            "--repo",
            &main_repo.to_string_lossy(),
            "--wave",
            "0",
            "--contract",
            &contract_path.to_string_lossy(),
            "--worktree",
            &format!("stage-rt={}", wt_rt.display()),
            "--receipt",
            &format!("stage-rt={}", receipt_path.display()),
        ],
        &[],
    )?;
    assert!(
        ok_wave,
        "wave integrate failed: stdout={wave_out}\nstderr={wave_err}"
    );

    Ok(())
}
