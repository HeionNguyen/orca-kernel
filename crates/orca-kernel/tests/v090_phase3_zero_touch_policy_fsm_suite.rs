use std::fs;
use std::path::Path;
use std::process::Command;

use orca_types::{
    DEFAULT_REPO_SPEC_IR_TOML, OrcaError, OrcaResult, RustWorkspaceFacts,
};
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

fn run_orca(kernel_home: &Path, args: &[&str]) -> OrcaResult<(bool, String, String)> {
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

fn create_phase3_git_workspace(repo: &Path) -> OrcaResult<String> {
    fs::create_dir_all(repo.join("crates/core-proto/src"))?;
    fs::create_dir_all(repo.join("crates/engine-srv/src"))?;
    fs::create_dir_all(repo.join("docs"))?;

    fs::write(
        repo.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/core-proto", "crates/engine-srv"]

[workspace.lints.clippy]
unwrap_used = "deny"
panic = "deny"
"#,
    )?;
    fs::write(
        repo.join("crates/core-proto/Cargo.toml"),
        "[package]\nname = \"core-proto\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/core-proto/src/lib.rs"),
        "pub struct Event { pub id: u64 }\n",
    )?;
    fs::write(
        repo.join("crates/engine-srv/Cargo.toml"),
        "[package]\nname = \"engine-srv\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore-proto = { path = \"../core-proto\" }\n",
    )?;
    fs::write(
        repo.join("crates/engine-srv/src/lib.rs"),
        "pub fn run(e: core_proto::Event) -> u64 { e.id }\n",
    )?;

    // Include headings + fenced bash block with `# comment` (must be ignored by heading extractor!) + >25 headings in docs/arch.md to verify 25-heading cap.
    fs::write(
        repo.join("AGENTS.md"),
        r#"# Project Constitution

## 1. Crate Boundaries
### 1.1 Shared Tier
```bash
# This bash comment inside a code fence MUST NOT be extracted as a Markdown heading
echo ok
```
## 2. Verification Rules
"#,
    )?;

    let mut big_doc = String::from("# Architecture Guide\n");
    for i in 1..=35 {
        big_doc.push_str(&format!("## Section {i}\nDetails for section {i}.\n"));
    }
    fs::write(repo.join("docs/architecture.md"), big_doc)?;
    fs::write(repo.join(".gitignore"), "target/\n")?;

    git_cmd(repo, &["init", "-b", "main"])?;
    git_cmd(repo, &["config", "user.email", "phase3@orca-kernel.local"])?;
    git_cmd(repo, &["config", "user.name", "Orca Phase3 Test"])?;
    git_cmd(repo, &["add", "."])?;
    git_cmd(repo, &["commit", "-m", "initial phase3 workspace"])?;
    git_cmd(repo, &["rev-parse", "HEAD"])
}

fn phase3_valid_spec_ir() -> &'static str {
    r#"schema_version = 1

[meta]
project_name = "phase3-demo"
ecosystem = "rust"
raw_sources = ["AGENTS.md", "docs/architecture.md"]

[[tiers]]
id = "shared"
owner_role = "core"
crates = ["core-proto"]
paths = ["Cargo.toml", "AGENTS.md"]
allowed_internal_tiers = ["shared"]
forbidden_internal_tiers = ["backend"]
provenance = "AGENTS.md#section-1"

[[tiers]]
id = "backend"
owner_role = "backend"
crates = ["engine-srv"]
allowed_internal_tiers = ["shared", "backend"]
provenance = "AGENTS.md#section-1"

[governance]
protected_branches = ["main", "master", "release/*"]
delivery_mode = "local_branch"
require_human_gate = true
required_roles = ["lead", "core", "backend", "frontend", "audit", "ops"]
held_out_prefixes = ["held_out_tests"]
"#
}

#[test]
fn phase3_zero_touch_run_start_auto_excludes_emits_headings_facts_and_blocks_bootstrapped()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let repo = tmp.path().join("repo");
    let _ = create_phase3_git_workspace(&repo)?;
    let ledger = repo.join(".orca/state/kernel.sqlite");

    let gitignore_before = fs::read(repo.join(".gitignore"))?;
    assert!(!repo.join(".orca").exists());

    // 1. Fresh repo with zero `.orca/` -> `run start` auto-excludes `.orca/`, writes `policy-facts.json`, enters `policy_syncing`, emits `bootstrap_policy`!
    let (ok, stdout, stderr) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-1",
            "run",
            "start",
            "--repo",
            &repo.to_string_lossy(),
            "--intent",
            "Add streaming event batching",
        ],
    )?;
    assert!(ok, "run start failed: {stderr}");

    let d1: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(d1["current_state"], "policy_syncing");
    assert_eq!(d1["action_kind"], "bootstrap_policy");
    assert_eq!(d1["target_role"], "core");
    assert_eq!(d1["policy_readiness"]["state"], "missing_policy");
    assert_eq!(d1["policy_readiness"]["git_excluded"], true);

    // `.gitignore` untouched; `.git/info/exclude` contains `.orca/`.
    assert_eq!(fs::read(repo.join(".gitignore"))?, gitignore_before);
    let exclude = fs::read_to_string(repo.join(".git/info/exclude"))?;
    assert!(exclude.lines().any(|l| l.trim() == ".orca/"));

    // Verify enriched `policy-facts.json` (`git_excluded_orca == true` + extracted headings ignoring code fences & capped at 25).
    let facts_path = repo.join(".orca/state/policy-facts.json");
    assert!(facts_path.is_file());
    let facts: RustWorkspaceFacts = serde_json::from_str(&fs::read_to_string(&facts_path)?)?;
    assert!(facts.git_excluded_orca);
    let agents_doc = facts
        .normative_docs
        .iter()
        .find(|d| d.rel_path == "AGENTS.md")
        .ok_or_else(|| OrcaError::Internal("missing AGENTS.md fact".to_string()))?;
    assert_eq!(agents_doc.kind, "primary_normative");
    assert_eq!(
        agents_doc.headings,
        vec![
            "L1: # Project Constitution",
            "L3: ## 1. Crate Boundaries",
            "L4: ### 1.1 Shared Tier",
            "L9: ## 2. Verification Rules",
        ]
    );
    let arch_doc = facts
        .normative_docs
        .iter()
        .find(|d| d.rel_path == "docs/architecture.md")
        .ok_or_else(|| OrcaError::Internal("missing docs/architecture.md fact".to_string()))?;
    assert_eq!(arch_doc.headings.len(), 25, "headings must be capped at 25");

    // 2. TCB HARD-BLOCK: `run advance --state bootstrapped` MUST FAIL while policy is missing!
    let (ok_bypass, _, err_bypass) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-1",
            "run",
            "advance",
            "--repo",
            &repo.to_string_lossy(),
            "--state",
            "bootstrapped",
        ],
    )?;
    assert!(!ok_bypass, "bootstrapped bypass MUST be hard-blocked by TCB");
    assert!(
        err_bypass.contains("policy violation"),
        "expected PolicyViolation error, got: {err_bypass}"
    );

    // 3. Convergence self-loop (`policy_syncing -> policy_syncing`) is legal.
    let (ok_loop, _, err_loop) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-1",
            "run",
            "advance",
            "--repo",
            &repo.to_string_lossy(),
            "--state",
            "policy_syncing",
        ],
    )?;
    assert!(ok_loop, "policy_syncing self-loop failed: {err_loop}");

    // 4. Author `.orca/spec.ir.toml` + `policy compile` -> `run next` routes to `@ops` for 1-Click `needs-you` gate, while `bootstrapped` is STILL blocked before `policy lock`!
    fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), phase3_valid_spec_ir())?;
    let (ok_comp, _, err_comp) = run_orca(
        &kernel_home,
        &["policy", "compile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_comp, "policy compile failed: {err_comp}");

    let (ok_next_ops, next_ops_out, err_next_ops) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-1",
            "run",
            "next",
            "--repo",
            &repo.to_string_lossy(),
        ],
    )?;
    assert!(ok_next_ops, "run next failed: {err_next_ops}");
    let d_ops: serde_json::Value = serde_json::from_str(&next_ops_out)?;
    assert_eq!(d_ops["current_state"], "policy_syncing");
    assert_eq!(d_ops["action_kind"], "bootstrap_policy");
    assert_eq!(d_ops["target_role"], "ops");
    assert_eq!(d_ops["policy_readiness"]["state"], "unlocked");

    let (ok_bypass_unlocked, _, _) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-1",
            "run",
            "advance",
            "--repo",
            &repo.to_string_lossy(),
            "--state",
            "bootstrapped",
        ],
    )?;
    assert!(
        !ok_bypass_unlocked,
        "bootstrapped MUST stay blocked while policy is unlocked"
    );

    // 5. Pause for Owner 1-Click approval (`policy_syncing -> paused_for_human`), then `@ops` runs `policy lock`, then `paused_for_human -> bootstrapped` PASSES!
    let (ok_pause, _, err_pause) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-1",
            "run",
            "advance",
            "--repo",
            &repo.to_string_lossy(),
            "--state",
            "paused_for_human",
        ],
    )?;
    assert!(ok_pause, "advance paused_for_human failed: {err_pause}");

    let (ok_lock, _, err_lock) = run_orca(
        &kernel_home,
        &["policy", "lock", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_lock, "policy lock failed: {err_lock}");

    let (ok_boot, boot_out, err_boot) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-1",
            "run",
            "advance",
            "--repo",
            &repo.to_string_lossy(),
            "--state",
            "bootstrapped",
        ],
    )?;
    assert!(ok_boot, "advance bootstrapped after lock failed: {err_boot}");
    let boot_rec: serde_json::Value = serde_json::from_str(&boot_out)?;
    assert_eq!(boot_rec["state"], "bootstrapped");

    // 6. Next run (`run-p3-2`) takes the `ReadyLocked` fast-path (`Idle -> Bootstrapped`) immediately!
    let (ok_fast, fast_out, err_fast) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-2",
            "run",
            "start",
            "--repo",
            &repo.to_string_lossy(),
            "--intent",
            "Second feature on locked repo",
        ],
    )?;
    assert!(ok_fast, "fast-path run start failed: {err_fast}");
    let d_fast: serde_json::Value = serde_json::from_str(&fast_out)?;
    assert_eq!(d_fast["current_state"], "idle");
    assert_eq!(d_fast["action_kind"], "run_kernel_command");
    assert_eq!(d_fast["target_role"], "lead");
    assert_eq!(d_fast["policy_readiness"]["state"], "ready_locked");

    let (ok_fast_boot, _, err_fast_boot) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-2",
            "run",
            "advance",
            "--repo",
            &repo.to_string_lossy(),
            "--state",
            "bootstrapped",
        ],
    )?;
    assert!(ok_fast_boot, "fast-path advance bootstrapped failed: {err_fast_boot}");

    Ok(())
}

#[test]
fn phase3_detects_agents_drift_reentering_policy_syncing_and_supports_worktree_fast_path()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let repo = tmp.path().join("repo");
    let wt_dir = tmp.path().join("wt-p3");
    let base_sha = create_phase3_git_workspace(&repo)?;
    let ledger = repo.join(".orca/state/kernel.sqlite");

    // Compile & lock policy first.
    fs::create_dir_all(repo.join(".orca"))?;
    fs::write(repo.join(DEFAULT_REPO_SPEC_IR_TOML), phase3_valid_spec_ir())?;
    let (ok_c, _, err_c) = run_orca(
        &kernel_home,
        &["policy", "compile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_c, "compile failed: {err_c}");
    let (ok_l, _, err_l) = run_orca(
        &kernel_home,
        &["policy", "lock", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok_l, "lock failed: {err_l}");

    // 1. Linked git worktree inherits `ReadyLocked` fast-path cleanly via `resolve_main_repo_root`.
    git_cmd(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "worker-p3-wt",
            &wt_dir.to_string_lossy(),
            &base_sha,
        ],
    )?;
    let (ok_wt, wt_out, err_wt) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-wt",
            "run",
            "start",
            "--repo",
            &wt_dir.to_string_lossy(),
            "--intent",
            "Worktree fast-path check",
        ],
    )?;
    assert!(ok_wt, "worktree run start failed: {err_wt}");
    let d_wt: serde_json::Value = serde_json::from_str(&wt_out)?;
    assert_eq!(d_wt["current_state"], "idle");
    assert_eq!(d_wt["policy_readiness"]["state"], "ready_locked");

    // 2. Edit 1 line in `AGENTS.md` -> next `run start` detects `Drifted`, enters `policy_syncing` with `drift_findings`, and blocks `bootstrapped`!
    fs::write(
        repo.join("AGENTS.md"),
        format!(
            "{}\n## 3. New Rule Added\n",
            fs::read_to_string(repo.join("AGENTS.md"))?
        ),
    )?;

    let (ok_drift, drift_out, err_drift) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-drift",
            "run",
            "start",
            "--repo",
            &repo.to_string_lossy(),
            "--intent",
            "Feature after AGENTS.md update",
        ],
    )?;
    assert!(ok_drift, "drift run start failed: {err_drift}");
    let d_drift: serde_json::Value = serde_json::from_str(&drift_out)?;
    assert_eq!(d_drift["current_state"], "policy_syncing");
    assert_eq!(d_drift["action_kind"], "bootstrap_policy");
    assert_eq!(d_drift["policy_readiness"]["state"], "drifted");
    let findings = d_drift["policy_readiness"]["drift_findings"]
        .as_array()
        .ok_or_else(|| OrcaError::Internal("missing drift_findings array".to_string()))?;
    assert!(
        findings
            .iter()
            .any(|f| f["kind"] == "spec_source_modified" && f["target"] == "AGENTS.md"),
        "expected AGENTS.md drift finding: {drift_out}"
    );
    assert!(d_drift["policy_drift_warning"].is_string());

    // Attempting `bootstrapped` while drifted MUST be rejected by TCB!
    let (ok_boot_drift, _, err_boot_drift) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-p3-drift",
            "run",
            "advance",
            "--repo",
            &repo.to_string_lossy(),
            "--state",
            "bootstrapped",
        ],
    )?;
    assert!(!ok_boot_drift, "drifted repo MUST block bootstrapped");
    assert!(err_boot_drift.contains("policy violation"));

    Ok(())
}
