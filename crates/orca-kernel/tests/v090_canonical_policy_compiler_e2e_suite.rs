use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_engine::KernelEngine;
use orca_types::{
    AssumeGuarantee, AssuranceTier, BarrierPolicy, BarrierStatus, ContractIR,
    DEFAULT_HELD_OUT_PREFIX, DEFAULT_REPO_CANONICAL_MD, DEFAULT_REPO_POLICY_LOCK,
    DEFAULT_REPO_POLICY_TOML, DEFAULT_REPO_SPEC_IR_TOML, FrameSpec, ObligationIR, OracleSpec,
    OrcaError, OrcaResult, StageContract, now_epoch_ms,
};
use serde_json::json;
use tempfile::TempDir;

fn orca_kernel_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn workspace_packs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../bot-packs")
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

fn write_mock_orca_cli(dir: &Path, log_path: &Path) -> OrcaResult<PathBuf> {
    let script_path = dir.join("orca");
    let script = format!(
        r#"#!/bin/sh
set -eu
echo "$*" >> "{log}"
case "${{1:-}}" in
  status)
    printf '{{"id":"local-status","ok":true,"result":{{"target":{{"kind":"local"}},"app":{{"running":true,"pid":4242}},"runtime":{{"state":"ready","reachable":true,"runtimeId":"rt-v090","appVersion":"1.4.322-mock"}},"graph":{{"state":"ready"}}}},"_meta":{{"runtimeId":"rt-v090"}}}}\n'
    ;;
  bot)
    if [ "${{2:-}}" = "list" ]; then
      printf '{{"id":"req-bots","ok":true,"result":{{"bots":[{{"id":"b1","name":"lead","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b2","name":"core","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b3","name":"backend","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b4","name":"frontend","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b5","name":"audit","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b6","name":"ops","agent":"claude","paused":false,"specialty":null,"linked":[]}}]}},"_meta":{{"runtimeId":"rt-v090"}}}}\n'
    elif [ "${{2:-}}" = "item" ] && [ "${{3:-}}" = "set" ]; then
      printf '{{"id":"req-item-set","ok":true,"result":{{"status":"needs-you"}},"_meta":{{"runtimeId":"rt-v090"}}}}\n'
    else
      exit 2
    fi
    ;;
  mcp)
    if [ "${{2:-}}" = "list" ]; then
      printf '{{"id":"req-mcp","ok":true,"result":{{"servers":[{{"id":"srv-orca-kernel","name":"orca-kernel","transport":"command","agentsOff":[],"enabledForNewWorkspaces":true,"enabledWorkspaceCount":1,"disabledWorkspaceCount":0,"pluginKey":null}}]}},"_meta":{{"runtimeId":"rt-v090"}}}}\n'
    else
      exit 2
    fi
    ;;
  *)
    exit 2
    ;;
esac
"#,
        log = log_path.display(),
    );
    write_executable_script(&script_path, &script)?;
    Ok(script_path)
}

fn write_fake_orca_user_data_mcp_config(user_data_dir: &Path) -> OrcaResult<()> {
    let tools_dir = user_data_dir.join("mcp-servers/.orca");
    fs::create_dir_all(&tools_dir)?;
    let body = json!({
        "servers": [
            {
                "id": "srv-orca-kernel",
                "name": "orca-kernel",
                "command": "/Users/test/.orca/kernel/bin/orca-kernel",
                "args": ["serve-mcp", "--auto-discover"],
                "sharedProcess": false,
                "agentsOff": [],
                "workspaces": { "later": true, "on": [], "off": [] }
            }
        ]
    });
    fs::write(
        tools_dir.join("bot-tools.json"),
        serde_json::to_vec_pretty(&body)?,
    )?;
    Ok(())
}

fn setup_fake_orca_bots(bots_dir: &Path) -> OrcaResult<()> {
    for (idx, role) in ["lead", "core", "backend", "frontend", "audit", "ops"]
        .iter()
        .enumerate()
    {
        let bot_dir = bots_dir.join(format!("ui-bot-{role}"));
        fs::create_dir_all(&bot_dir)?;
        let bot_json = json!({
            "id": format!("bot-uuid-{}", idx + 1),
            "name": role,
            "model": "claude-opus-ui-selected"
        });
        fs::write(
            bot_dir.join("bot.json"),
            serde_json::to_vec_pretty(&bot_json)?,
        )?;
        fs::write(bot_dir.join("AGENTS.md"), "# Sacred UI AGENTS.md\n")?;
    }
    Ok(())
}

fn setup_fake_kernel_home(kernel_home: &Path) -> OrcaResult<()> {
    let bin_dir = kernel_home.join("bin");
    fs::create_dir_all(&bin_dir)?;
    fs::copy(orca_kernel_bin(), bin_dir.join("orca-kernel"))?;
    copy_dir_recursive(&workspace_packs_dir(), &kernel_home.join("packs"))?;
    Ok(())
}

fn run_orca(kernel_home: &Path, args: &[&str]) -> OrcaResult<(bool, String, String)> {
    let out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", kernel_home)
        .args(args)
        .output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[test]
fn v090_full_lifecycle_e2e_zero_touch_policy_oss_hygiene_airlock_and_restore() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let orca_bots_dir = tmp.path().join("orca-bots");
    let orca_user_data = tmp.path().join("orca-user-data");
    let worker_skill_dir = tmp.path().join("agents-skills/orca-kernel-worker");
    let mock_bin_dir = tmp.path().join("mock-bin");
    let mock_log = tmp.path().join("mock-orca.log");
    let main_repo = tmp.path().join("oss-studio");
    let wt_engine = tmp.path().join("wt-engine");

    fs::create_dir_all(&mock_bin_dir)?;
    setup_fake_kernel_home(&kernel_home)?;
    setup_fake_orca_bots(&orca_bots_dir)?;
    write_fake_orca_user_data_mcp_config(&orca_user_data)?;
    let mock_orca = write_mock_orca_cli(&mock_bin_dir, &mock_log)?;

    // Sync 6 Control Bots & universal worker stub so `doctor --strict` verifies all 6 checks end-to-end.
    let (ok_sync, _, err_sync) = run_orca(
        &kernel_home,
        &[
            "sync-bots",
            "--packs-dir",
            &kernel_home.join("packs").to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
        ],
    )?;
    assert!(ok_sync, "sync-bots failed: {err_sync}");

    // Build a fresh multi-crate Git repo with `AGENTS.md`, `docs/`, `held_out_tests/`, and a strict `OSS-HYGIENE` `scripts/repo-gate.sh`!
    for d in [
        "crates/oss-proto/src",
        "crates/oss-engine/src/rt",
        "crates/oss-ui/src",
        "crates/oss-app/src",
        "docs",
        "scripts",
        "held_out_tests",
    ] {
        fs::create_dir_all(main_repo.join(d))?;
    }
    fs::write(
        main_repo.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/oss-proto", "crates/oss-engine", "crates/oss-ui", "crates/oss-app"]

[workspace.lints.clippy]
unwrap_used = "deny"
panic = "deny"
"#,
    )?;
    fs::write(
        main_repo.join("crates/oss-proto/Cargo.toml"),
        "[package]\nname = \"oss-proto\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        main_repo.join("crates/oss-proto/src/lib.rs"),
        "pub struct Frame { pub id: u64 }\n",
    )?;
    fs::write(
        main_repo.join("crates/oss-engine/Cargo.toml"),
        "[package]\nname = \"oss-engine\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\noss-proto = { path = \"../oss-proto\" }\n",
    )?;
    fs::write(
        main_repo.join("crates/oss-engine/src/lib.rs"),
        "pub mod rt;\npub fn step() -> u64 { 1 }\n",
    )?;
    fs::write(
        main_repo.join("crates/oss-engine/src/rt/mod.rs"),
        "pub fn tick(v: u64) -> u64 { v.wrapping_add(1) }\n",
    )?;
    fs::write(
        main_repo.join("crates/oss-ui/Cargo.toml"),
        "[package]\nname = \"oss-ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\noss-proto = { path = \"../oss-proto\" }\n",
    )?;
    fs::write(
        main_repo.join("crates/oss-ui/src/lib.rs"),
        "pub fn draw(f: oss_proto::Frame) -> u64 { f.id }\n",
    )?;
    fs::write(
        main_repo.join("crates/oss-app/Cargo.toml"),
        "[package]\nname = \"oss-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\noss-engine = { path = \"../oss-engine\" }\noss-ui = { path = \"../oss-ui\" }\n",
    )?;
    fs::write(
        main_repo.join("crates/oss-app/src/main.rs"),
        "fn main() { let _ = oss_engine::step(); }\n",
    )?;
    fs::write(
        main_repo.join("AGENTS.md"),
        "# OSS Studio Constitution\n## 1. Crate Tiers\n## 2. OSS Hygiene\n",
    )?;
    fs::write(
        main_repo.join("docs/architecture.md"),
        "# Architecture\n## Signal Flow\n",
    )?;
    fs::write(
        main_repo.join("held_out_tests/check_step.sh"),
        "#!/bin/sh\ngrep -q '42' crates/oss-engine/src/lib.rs\n",
    )?;
    // Strict `OSS-HYGIENE` gate script: fails if `.orca` appears in `git ls-files` OR `.gitignore`,
    // and also works inside a git-free TCB CoW Slot (`git archive | tar`).
    write_executable_script(
        &main_repo.join("scripts/repo-gate.sh"),
        r#"#!/bin/sh
set -eu
if grep -q '\.orca' .gitignore; then
  echo "OSS-HYGIENE FAIL: .gitignore must not reference .orca" >&2
  exit 1
fi
if [ -d .git ] || [ -f .git ]; then
  if [ -n "$(git ls-files -- .orca)" ]; then
    echo "OSS-HYGIENE FAIL: tracked files found under .orca/" >&2
    exit 1
  fi
fi
if grep -q 'FORBIDDEN_GATE_MARKER' crates/oss-engine/src/lib.rs; then
  echo "GATE FAIL: FORBIDDEN_GATE_MARKER detected" >&2
  exit 1
fi
echo "OSS-HYGIENE & REPO-GATE PASS"
"#,
    )?;
    fs::write(main_repo.join(".gitignore"), "target/\n")?;

    git_cmd(&main_repo, &["init", "-b", "main"])?;
    git_cmd(&main_repo, &["config", "user.email", "e2e@orca-kernel.local"])?;
    git_cmd(&main_repo, &["config", "user.name", "Orca v0.9.0 E2E"])?;
    git_cmd(&main_repo, &["add", "."])?;
    git_cmd(&main_repo, &["commit", "-m", "initial clean oss-studio"])?;
    let base_sha = git_cmd(&main_repo, &["rev-parse", "HEAD"])?;
    let gitignore_orig = fs::read(main_repo.join(".gitignore"))?;

    let ledger_path = main_repo.join(".orca/state/kernel.sqlite");

    // 1. Zero-touch `run start` (0 manual policy commands) -> `missing_policy`, `.git/info/exclude`, `policy-facts.json`, `policy_syncing`.
    let (ok_start, start_out, start_err) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v090",
            "run",
            "start",
            "--repo",
            &main_repo.to_string_lossy(),
            "--intent",
            "Return 42 from oss_engine::step",
        ],
    )?;
    assert!(ok_start, "run start failed: {start_err}");
    let d_start: serde_json::Value = serde_json::from_str(&start_out)?;
    assert_eq!(d_start["current_state"], "policy_syncing");
    assert_eq!(d_start["action_kind"], "bootstrap_policy");
    assert_eq!(d_start["policy_readiness"]["state"], "missing_policy");
    assert_eq!(d_start["policy_readiness"]["git_excluded"], true);
    assert_eq!(fs::read(main_repo.join(".gitignore"))?, gitignore_orig);
    assert!(main_repo.join(".orca/state/policy-facts.json").is_file());

    // 2. Author `.orca/spec.ir.toml` -> `policy compile` -> `policy.toml` + `SPEC-CANONICAL.md` + `policy-dossier.md` (`Q4=0, Q3=0`).
    fs::write(
        main_repo.join(DEFAULT_REPO_SPEC_IR_TOML),
        r#"schema_version = 1

[meta]
project_name = "oss-studio"
ecosystem = "rust"
raw_sources = ["AGENTS.md", "docs/architecture.md", "scripts/repo-gate.sh"]

[[tiers]]
id = "shared"
owner_role = "core"
crates = ["oss-proto"]
paths = ["Cargo.toml", "AGENTS.md", "docs/**"]
allowed_internal_tiers = ["shared"]
forbidden_internal_tiers = ["backend", "ui", "glue"]
provenance = "AGENTS.md#section-1"

[[tiers]]
id = "backend"
owner_role = "backend"
crates = ["oss-engine"]
allowed_internal_tiers = ["shared", "backend"]
forbidden_internal_tiers = ["ui", "glue"]
provenance = "AGENTS.md#section-1"

[[tiers]]
id = "ui"
owner_role = "frontend"
crates = ["oss-ui"]
allowed_internal_tiers = ["shared", "ui"]
forbidden_internal_tiers = ["backend", "glue"]
provenance = "AGENTS.md#section-1"

[[tiers]]
id = "glue"
owner_role = "core"
crates = ["oss-app"]
allowed_internal_tiers = ["shared", "backend", "ui"]
provenance = "AGENTS.md#section-1"

[[invariants]]
kind = "entrypoint_limit"
id = "INV-THIN-MAIN"
path_pattern = "crates/oss-app/src/main.rs"
max_lines = 150
severity = "p1"
reason = "thin glue entrypoint"
provenance = "AGENTS.md#section-1"

[[invariants]]
kind = "realtime_zone"
id = "INV-RT-ENGINE"
path_patterns = ["crates/oss-engine/src/rt/**"]
reason = "zero-alloc RT zone"
provenance = "AGENTS.md#section-1"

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
"#,
    )?;

    let (ok_comp, comp_out, comp_err) = run_orca(
        &kernel_home,
        &["policy", "compile", "--repo", &main_repo.to_string_lossy()],
    )?;
    assert!(ok_comp, "policy compile failed: {comp_err}");
    let comp_json: serde_json::Value = serde_json::from_str(&comp_out)?;
    assert_eq!(comp_json["ratifiable"], true);
    assert_eq!(comp_json["reconcile"]["hard_conflict_count"], 0);
    assert_eq!(comp_json["reconcile"]["uncovered_reality_count"], 0);
    assert!(main_repo.join(DEFAULT_REPO_POLICY_TOML).is_file());
    assert!(main_repo.join(DEFAULT_REPO_CANONICAL_MD).is_file());
    let dossier_path = main_repo.join(".orca/state/policy-dossier.md");
    assert!(dossier_path.is_file());

    // 3. 1-Click Native `needs-you` approval card -> `paused_for_human` -> `policy lock` -> `bootstrapped`!
    let (ok_gate, _, err_gate) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v090",
            "adapter",
            "orca",
            "--orca-bin",
            &mock_orca.to_string_lossy(),
            "publish-gate",
            "--item",
            "1",
            "--dossier",
            &dossier_path.to_string_lossy(),
            "--question",
            "Approve & lock canonical policy for oss-studio?",
        ],
    )?;
    assert!(ok_gate, "publish-gate failed: {err_gate}");
    let mock_calls = fs::read_to_string(&mock_log)?;
    assert!(mock_calls.contains("bot item set --id 1 --status needs-you --comment-file"));

    let (ok_pause, _, err_pause) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v090",
            "run",
            "advance",
            "--repo",
            &main_repo.to_string_lossy(),
            "--state",
            "paused_for_human",
        ],
    )?;
    assert!(ok_pause, "advance paused_for_human failed: {err_pause}");

    let (ok_lock, _, err_lock) = run_orca(
        &kernel_home,
        &["policy", "lock", "--repo", &main_repo.to_string_lossy()],
    )?;
    assert!(ok_lock, "policy lock failed: {err_lock}");
    assert!(main_repo.join(DEFAULT_REPO_POLICY_LOCK).is_file());

    let (ok_boot, _, err_boot) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v090",
            "run",
            "advance",
            "--repo",
            &main_repo.to_string_lossy(),
            "--state",
            "bootstrapped",
        ],
    )?;
    assert!(ok_boot, "advance bootstrapped after lock failed: {err_boot}");

    // 4. Execute strict `scripts/repo-gate.sh` (`OSS-HYGIENE`) -> 100% PASS!
    let gate_status = Command::new("sh")
        .arg("scripts/repo-gate.sh")
        .current_dir(&main_repo)
        .status()?;
    assert!(gate_status.success(), "OSS-HYGIENE repo-gate.sh MUST PASS");

    // 5. Linked `git worktree` -> `stage bind` -> edit -> `verify-worktree` (runs `repo-gate.sh` in TCB Airlock!) -> `wave integrate` -> `doctor --strict` 6/6 PASS!
    let stage = StageContract {
        stage_id: "stage-engine".to_string(),
        wave_index: 0,
        crate_name: "oss-engine".to_string(),
        objective: "Update step() to return 42".to_string(),
        frame: FrameSpec::new(
            vec!["crates/oss-engine".to_string()],
            vec!["crates/oss-engine".to_string()],
            vec!["crates/oss-ui".to_string()],
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
        )?,
        assume_guarantee: AssumeGuarantee {
            assumes: vec!["clean base".to_string()],
            guarantees: vec!["step() returns 42 and repo-gate passes".to_string()],
        },
        obligations: vec![ObligationIR {
            obligation_id: "obl-ho".to_string(),
            description: "held-out check".to_string(),
            oracle_id: "orc-ho".to_string(),
            required: true,
        }],
        oracles: vec![OracleSpec {
            oracle_id: "orc-ho".to_string(),
            command: vec!["sh".to_string(), "held_out_tests/check_step.sh".to_string()],
            timeout_secs: 15,
            is_held_out: true,
        }],
        tier: AssuranceTier::Tier2Standard,
    };
    let contract = ContractIR::new(
        "slice-v090-e2e".to_string(),
        1,
        base_sha.clone(),
        vec![stage],
    )?;
    let contract_path = tmp.path().join("contract.ir.json");
    fs::write(&contract_path, serde_json::to_vec_pretty(&contract)?)?;

    git_cmd(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "worker-v090-engine",
            &wt_engine.to_string_lossy(),
            &base_sha,
        ],
    )?;

    let engine = KernelEngine::open(&ledger_path)?;
    engine.open_wave_barrier("bar-w0", "run-v090", 0, 1, BarrierPolicy::AllMustPass)?;
    engine.enqueue_task("task-eng", "run-v090", "bar-w0", "worker", 10, 3)?;
    assert!(engine.dispatch_next_ready("worker", now_epoch_ms())?.is_some());

    let (ok_bind, _, err_bind) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v090",
            "stage",
            "bind",
            "--repo",
            &main_repo.to_string_lossy(),
            "--worktree",
            &wt_engine.to_string_lossy(),
            "--stage",
            "stage-engine",
            "--pack",
            "backend",
            "--base-sha",
            &base_sha,
            "--write-footprint",
            "crates/oss-engine",
            "--attempt",
            "1",
            "--bot-item",
            "1",
        ],
    )?;
    assert!(ok_bind, "stage bind failed: {err_bind}");

    fs::write(
        wt_engine.join("crates/oss-engine/src/lib.rs"),
        "pub mod rt;\npub fn step() -> u64 { 42 }\n",
    )?;

    let receipt_path = tmp.path().join("receipt-engine.json");
    let (ok_ver, ver_out, ver_err) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-v090",
            "verify-worktree",
            "--repo",
            &main_repo.to_string_lossy(),
            "--worktree",
            &wt_engine.to_string_lossy(),
            "--stage",
            "stage-engine",
            "--contract",
            &contract_path.to_string_lossy(),
            "--base-sha",
            &base_sha,
            "--task-id",
            "task-eng",
            "--receipt-out",
            &receipt_path.to_string_lossy(),
        ],
    )?;
    assert!(ok_ver, "verify-worktree failed: stdout={ver_out} stderr={ver_err}");
    assert!(
        ver_out.contains("gate:repo-gate"),
        "expected policy verification gate `gate:repo-gate` executed in Airlock: {ver_out}"
    );
    assert_eq!(engine.get_barrier("bar-w0")?.status, BarrierStatus::Fired);

    let (ok_wave, wave_out, wave_err) = run_orca(
        &kernel_home,
        &[
            "--run-id",
            "run-v090",
            "wave",
            "integrate",
            "--repo",
            &main_repo.to_string_lossy(),
            "--wave",
            "0",
            "--contract",
            &contract_path.to_string_lossy(),
            "--worktree",
            &format!("stage-engine={}", wt_engine.display()),
            "--receipt",
            &format!("stage-engine={}", receipt_path.display()),
        ],
    )?;
    assert!(ok_wave, "wave integrate failed: stdout={wave_out} stderr={wave_err}");

    let (ok_doc1, doc1_out, doc1_err) = run_orca(
        &kernel_home,
        &[
            "doctor",
            "--kernel-home",
            &kernel_home.to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
            "--repo",
            &main_repo.to_string_lossy(),
            "--orca-bin",
            &mock_orca.to_string_lossy(),
            "--orca-user-data-dir",
            &orca_user_data.to_string_lossy(),
            "--strict",
        ],
    )?;
    assert!(ok_doc1, "doctor --strict failed: stdout={doc1_out} stderr={doc1_err}");
    let doc1: serde_json::Value = serde_json::from_str(&doc1_out)?;
    assert_eq!(doc1["pass_count"], 6);
    assert_eq!(doc1["warn_count"], 0);
    assert_eq!(doc1["fail_count"], 0);
    assert_eq!(doc1["kernel_version"], env!("CARGO_PKG_VERSION"));

    // 6. Simulate `git clean -fdx` wiping `.orca/` -> `policy restore` -> `policy check` & `doctor --strict` 6/6 PASS!
    fs::remove_dir_all(main_repo.join(".orca"))?;
    assert!(!main_repo.join(DEFAULT_REPO_POLICY_TOML).exists());

    let (ok_res, _, err_res) = run_orca(
        &kernel_home,
        &["policy", "restore", "--repo", &main_repo.to_string_lossy()],
    )?;
    assert!(ok_res, "policy restore failed: {err_res}");

    let (ok_chk, _, err_chk) = run_orca(
        &kernel_home,
        &["policy", "check", "--repo", &main_repo.to_string_lossy()],
    )?;
    assert!(ok_chk, "policy check after restore failed: {err_chk}");

    let (ok_doc2, doc2_out, doc2_err) = run_orca(
        &kernel_home,
        &[
            "doctor",
            "--kernel-home",
            &kernel_home.to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
            "--repo",
            &main_repo.to_string_lossy(),
            "--orca-bin",
            &mock_orca.to_string_lossy(),
            "--orca-user-data-dir",
            &orca_user_data.to_string_lossy(),
            "--strict",
        ],
    )?;
    assert!(ok_doc2, "doctor --strict after restore failed: stdout={doc2_out} stderr={doc2_err}");
    let doc2: serde_json::Value = serde_json::from_str(&doc2_out)?;
    assert_eq!(doc2["pass_count"], 6);
    assert_eq!(doc2["warn_count"], 0);
    assert_eq!(doc2["fail_count"], 0);

    Ok(())
}
