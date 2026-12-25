use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use orca_engine::KernelEngine;
use orca_types::{DeliveryEvidence, OrcaError, OrcaResult, SlotLeaseStatus, sha256_parts};
use tempfile::TempDir;

fn orca_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn run_orca_with_env(args: &[&str], envs: &[(&str, &str)]) -> OrcaResult<(bool, String, String)> {
    let mut cmd = Command::new(orca_bin());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|e| OrcaError::Io(format!("failed to invoke orca-kernel: {e}")))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn run_orca(args: &[&str]) -> OrcaResult<(bool, String, String)> {
    run_orca_with_env(args, &[])
}

fn run_git(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .map_err(|e| OrcaError::Io(format!("git {:?} failed: {e}", args)))?;
    if !out.status.success() {
        return Err(OrcaError::Io(format!(
            "git {:?} exited non-zero: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn v070_p3_gate_1_mealy_run_fsm_full_lifecycle_and_illegal_transition_rejection() -> OrcaResult<()>
{
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"fsm-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(repo.join("src/lib.rs"), "pub fn demo() -> u32 { 1 }\n")?;
    let ledger = tmp.path().join("kernel.sqlite");
    let repo_s = repo.display().to_string();
    let ledger_s = ledger.display().to_string();
    let kh_s = kernel_home.display().to_string();

    // Initialize & lock policy so RunFsm takes the `ReadyLocked` fast-path.
    let (ok_init, _, err_init) = run_orca_with_env(
        &["policy", "init", "--repo", &repo_s, "--preset", "rust-multi-tier"],
        &[("ORCA_KERNEL_HOME", &kh_s)],
    )?;
    assert!(ok_init, "policy init failed: {err_init}");
    let (ok_lock, _, err_lock) = run_orca_with_env(
        &["policy", "lock", "--repo", &repo_s],
        &[("ORCA_KERNEL_HOME", &kh_s)],
    )?;
    assert!(ok_lock, "policy lock failed: {err_lock}");

    // 1. Start RunFsm -> Idle directive suggests bootstrap (`dag`, `index`, `run advance --state bootstrapped`).
    let (ok, out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "run",
        "start",
        "--repo",
        &repo_s,
        "--intent",
        "Implement Slice 11",
    ])?;
    assert!(ok, "run start failed: {err}");
    let d0: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(d0["current_state"], "idle");
    assert_eq!(d0["target_role"], "lead");

    // 2. Advance Idle -> Bootstrapped -> ContractCompiled.
    let (ok, _, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "run",
        "advance",
        "--repo",
        &repo_s,
        "--state",
        "bootstrapped",
    ])?;
    assert!(ok, "advance bootstrapped failed: {err}");

    let (ok, _, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "run",
        "advance",
        "--repo",
        &repo_s,
        "--state",
        "contract_compiled",
        "--contract",
        "contract.ir.json",
        "--total-waves",
        "2",
    ])?;
    assert!(ok, "advance contract_compiled failed: {err}");

    // 3. Guard check: skipping Shift-Left RFC (`contract_compiled -> wave_dispatched`) MUST be rejected!
    let (ok_skip, _, err_skip) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "run",
        "advance",
        "--repo",
        &repo_s,
        "--state",
        "wave_dispatched",
    ])?;
    assert!(!ok_skip, "skipping rfc_verified must be rejected");
    assert!(err_skip.contains("illegal RunFsm transition"));

    // 4. Next action at `contract_compiled` routes to `@audit` for Shift-Left RFC!
    let (ok, next_rfc, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "run",
        "next",
        "--repo",
        &repo_s,
    ])?;
    assert!(ok, "run next failed: {err}");
    let d_rfc: serde_json::Value = serde_json::from_str(&next_rfc)?;
    assert_eq!(d_rfc["target_role"], "audit");
    assert_eq!(d_rfc["action_kind"], "dispatch_role");

    // 5. Complete full lifecycle: RfcVerified -> Wave 0 -> Wave 1 -> Auditing -> QuotientFix -> Auditing -> Admitted -> Delivered -> Cleaned.
    for args in [
        vec!["--state", "rfc_verified"],
        vec!["--state", "wave_dispatched", "--wave", "0", "--barrier-id", "bar-w0"],
        vec!["--state", "wave_settled", "--wave", "0"],
        vec!["--state", "wave_dispatched", "--wave", "1", "--barrier-id", "bar-w1"],
        vec!["--state", "wave_settled", "--wave", "1"],
        vec!["--state", "auditing"],
        vec!["--state", "quotient_fix"],
        vec!["--state", "wave_dispatched", "--wave", "0", "--round", "2"],
        vec!["--state", "wave_settled", "--wave", "1"],
        vec!["--state", "auditing"],
        vec!["--state", "admitted"],
        vec!["--state", "delivered"],
        vec!["--state", "cleaned"],
    ] {
        let mut full = vec![
            "--ledger",
            &ledger_s,
            "--run-id",
            "slice-11",
            "run",
            "advance",
            "--repo",
            &repo_s,
        ];
        full.extend(args);
        let (ok, _, err) = run_orca(&full)?;
        assert!(ok, "advance {:?} failed: {err}", full);
    }

    // 6. Final `run next` returns `action_kind = complete`, and SHA-256 event hash chain is 100% valid!
    let (ok, final_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "run",
        "next",
        "--repo",
        &repo_s,
    ])?;
    assert!(ok, "final run next failed: {err}");
    let d_final: serde_json::Value = serde_json::from_str(&final_out)?;
    assert_eq!(d_final["current_state"], "cleaned");
    assert_eq!(d_final["action_kind"], "complete");

    let (ok_vl, _, err_vl) = run_orca(&["--ledger", &ledger_s, "verify-ledger"])?;
    assert!(ok_vl, "verify-ledger failed: {err_vl}");

    Ok(())
}

#[test]
fn v070_p3_gate_2_delivery_saga_protected_branch_human_gate_and_idempotent_mock_gh()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let bare = tmp.path().join("origin.git");
    let repo = tmp.path().join("work-repo");
    fs::create_dir_all(&bare)?;
    fs::create_dir_all(&repo)?;

    // Initialize bare remote + local repo on `main`.
    run_git(&bare, &["init", "--bare"])?;
    run_git(&repo, &["init", "-b", "main"])?;
    run_git(&repo, &["config", "user.email", "dev@example.com"])?;
    run_git(&repo, &["config", "user.name", "Orca Dev"])?;
    fs::write(repo.join("README.md"), "# Demo\n")?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-m", "chore: initial"])?;
    run_git(&repo, &["remote", "add", "origin", &bare.display().to_string()])?;
    run_git(&repo, &["push", "-u", "origin", "main"])?;

    // Stage a real verified code change on disk.
    fs::write(repo.join("feature.txt"), "slice 11 verified output\n")?;

    let ledger = tmp.path().join("kernel.sqlite");
    let ledger_s = ledger.display().to_string();
    let repo_s = repo.display().to_string();

    // Create deterministic mock `gh` CLI recording create vs edit counts to verify Saga idempotency!
    let mock_state = tmp.path().join("mock_gh_state");
    fs::create_dir_all(&mock_state)?;
    let mock_gh = tmp.path().join("mock-gh.sh");
    fs::write(
        &mock_gh,
        format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
STATE_DIR="{state}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  if [ -f "$STATE_DIR/pr_created" ]; then
    echo '[{{"number":42,"url":"https://github.com/example/demo/pull/42"}}]'
  else
    echo '[]'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  echo 1 >> "$STATE_DIR/create_calls"
  touch "$STATE_DIR/pr_created"
  echo "https://github.com/example/demo/pull/42"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  echo 1 >> "$STATE_DIR/edit_calls"
  echo "https://github.com/example/demo/pull/42"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "checks" ]; then
  echo "all checks green"
  exit 0
fi
exit 1
"#,
            state = mock_state.display()
        ),
    )?;
    let mut perms = fs::metadata(&mock_gh)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_gh, perms)?;

    // Write policy with `delivery.mode = "pr_review"`, `require_human_gate = true`.
    fs::create_dir_all(repo.join(".orca"))?;
    fs::write(
        repo.join(".orca/policy.toml"),
        r#"schema_version = 2
project_name = "demo"

[delivery]
mode = "pr_review"
remote = "origin"
base_branch = "main"
branch_template = "orca/{run_id}"
require_human_gate = true
require_ci_green = true
protected_branches = ["main", "master", "release/*"]
"#,
    )?;

    // A. Protected branch guard MUST reject writing directly to `main`!
    let bad_pol = tmp.path().join("bad-protected.policy.toml");
    fs::write(
        &bad_pol,
        r#"schema_version = 2
project_name = "demo"

[delivery]
mode = "local_branch"
branch_template = "main"
protected_branches = ["main"]
"#,
    )?;
    let good_ev = DeliveryEvidence {
        run_id: "slice-11".to_string(),
        title: "feat(slice-11): add verified feature".to_string(),
        summary: "End-to-end verified Slice 11 delivery".to_string(),
        contract_hash: "sha256:contract11".to_string(),
        policy_hash: "sha256:policy11".to_string(),
        in_toto_chain_hash: "sha256:chain11".to_string(),
        audit_verdict: "approved".to_string(),
        p0_count: 0,
        p1_count: 0,
        touched_crates: vec!["demo-core".to_string()],
        convergence_trace: vec!["V(0)=(1,0,0)".to_string(), "V(1)=(0,0,0)".to_string()],
        otel_summary: Some("42s, 100% adherence".to_string()),
    };
    let ev_path = tmp.path().join("evidence.json");
    fs::write(&ev_path, serde_json::to_vec_pretty(&good_ev)?)?;
    let ev_s = ev_path.display().to_string();

    let (ok_prot, _, err_prot) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "--policy",
        &bad_pol.display().to_string(),
        "deliver",
        "prepare",
        "--repo",
        &repo_s,
        "--evidence",
        &ev_s,
    ])?;
    assert!(!ok_prot, "delivery to protected branch `main` must fail");
    assert!(err_prot.contains("protected branch"));

    // B. P0 audit finding MUST block `deliver publish`!
    let mut bad_ev = good_ev.clone();
    bad_ev.p0_count = 1;
    let bad_ev_path = tmp.path().join("bad_evidence.json");
    fs::write(&bad_ev_path, serde_json::to_vec_pretty(&bad_ev)?)?;
    let (ok_p0, _, err_p0) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "deliver",
        "publish",
        "--repo",
        &repo_s,
        "--evidence",
        &bad_ev_path.display().to_string(),
    ])?;
    assert!(!ok_p0, "publish with p0_count > 0 must be rejected");
    assert!(err_p0.contains("p0_count=1"));

    // C. Local-first `deliver prepare` commits on `orca/slice-11` with Crypto Trailers + Verification Dossier!
    let dossier_path = tmp.path().join("dossier.md");
    let (ok_prep, prep_out, err_prep) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "deliver",
        "prepare",
        "--repo",
        &repo_s,
        "--evidence",
        &ev_s,
        "--out-dossier",
        &dossier_path.display().to_string(),
    ])?;
    assert!(ok_prep, "deliver prepare failed: {err_prep}");
    let prep_json: serde_json::Value = serde_json::from_str(&prep_out)?;
    assert_eq!(prep_json["saga"]["branch_name"], "orca/slice-11");
    assert_eq!(prep_json["saga"]["state"], "branch_committed");
    let action_hash = prep_json["saga"]["action_hash"]
        .as_str()
        .ok_or_else(|| OrcaError::Internal("missing action_hash".to_string()))?
        .to_string();
    let log_msg = run_git(&repo, &["log", "-1", "--pretty=%B"])?;
    assert!(log_msg.contains("Orca-Contract-Hash: sha256:contract11"));
    assert!(log_msg.contains("Orca-InToto-Chain: sha256:chain11"));
    assert!(fs::read_to_string(&dossier_path)?.contains("## Orca Verification Dossier"));

    // D. Axiom 3 Human Gate enforcement: `deliver publish` without `--gate-id` MUST fail!
    let mock_gh_s = mock_gh.display().to_string();
    let (ok_nogate, _, err_nogate) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_s,
            "--run-id",
            "slice-11",
            "deliver",
            "publish",
            "--repo",
            &repo_s,
            "--evidence",
            &ev_s,
        ],
        &[("ORCA_GH_BIN", &mock_gh_s)],
    )?;
    assert!(!ok_nogate, "deliver publish without Human Gate must fail");
    assert!(err_nogate.contains("require_human_gate"));

    // E. Approve Human Gate -> `deliver publish --gate-id gate-s11 --check-ci` pushes & opens PR #42!
    let (ok_ap, _, err_ap) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "slice-11",
        "deliver",
        "approve-gate",
        "--gate-id",
        "gate-s11",
        "--action-name",
        "deliver_publish",
        "--action-hash",
        &action_hash,
        "--decided-by",
        "owner-alice",
    ])?;
    assert!(ok_ap, "approve-gate failed: {err_ap}");

    let (ok_pub1, pub1_out, err_pub1) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_s,
            "--run-id",
            "slice-11",
            "deliver",
            "publish",
            "--repo",
            &repo_s,
            "--evidence",
            &ev_s,
            "--gate-id",
            "gate-s11",
            "--check-ci",
        ],
        &[("ORCA_GH_BIN", &mock_gh_s)],
    )?;
    assert!(ok_pub1, "deliver publish 1 failed: {err_pub1}");
    let pub1_json: serde_json::Value = serde_json::from_str(&pub1_out)?;
    assert_eq!(pub1_json["pushed"], true);
    assert_eq!(pub1_json["pr_created_or_updated"], true);
    assert_eq!(pub1_json["ci_passed"], true);
    assert_eq!(pub1_json["saga"]["pr_number"], 42);
    assert_eq!(pub1_json["saga"]["state"], "ci_verified");

    // F. Saga Retry Idempotency: calling `deliver publish` a second time edits PR #42 (create_calls stays 1)!
    let (ok_pub2, _, err_pub2) = run_orca_with_env(
        &[
            "--ledger",
            &ledger_s,
            "--run-id",
            "slice-11",
            "deliver",
            "publish",
            "--repo",
            &repo_s,
            "--evidence",
            &ev_s,
            "--gate-id",
            "gate-s11",
            "--check-ci",
        ],
        &[("ORCA_GH_BIN", &mock_gh_s)],
    )?;
    assert!(ok_pub2, "deliver publish retry failed: {err_pub2}");
    let creates = fs::read_to_string(mock_state.join("create_calls"))?.lines().count();
    let edits = fs::read_to_string(mock_state.join("edit_calls"))?.lines().count();
    assert_eq!(creates, 1, "idempotent saga must NEVER create duplicate PRs");
    assert_eq!(edits, 1, "retry must update existing PR #42");

    Ok(())
}

#[test]
fn v070_p3_gate_3_three_tier_lease_gc_preserves_active_slots_warm_targets_and_gates_destructive()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    let ledger = state_dir.join("kernel.sqlite");
    fs::create_dir_all(repo.join("src"))?;
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n")?;

    let repo_s = repo.display().to_string();
    let state_s = state_dir.display().to_string();
    let ledger_s = ledger.display().to_string();

    // Provision 2 slots with durable leases registered in kernel.sqlite!
    for sid in ["slot-committed", "slot-active"] {
        let (ok, _, err) = run_orca(&[
            "--ledger",
            &ledger_s,
            "--run-id",
            "run-gc",
            "slot",
            "provision",
            "--state-dir",
            &state_s,
            "--slot-id",
            sid,
            "--repo",
            &repo_s,
        ])?;
        assert!(ok, "slot provision {sid} failed: {err}");
        // Write warm Cargo target cache markers in both targets/ directories.
        fs::write(state_dir.join("targets").join(sid).join("warm.rlib"), "warm-cache")?;
    }

    // Mark `slot-committed` as Committed while leaving `slot-active` Active & unexpired.
    let engine = KernelEngine::open(&ledger)?;
    engine.mark_slot_lease_status("slot-committed", SlotLeaseStatus::Committed)?;

    // 1. Tier 1 (`gc --tier safe`): reclaims `slot-committed` slot/tmp, skips `slot-active`, PRESERVES BOTH warm `targets/`!
    let (ok_safe, safe_out, err_safe) = run_orca(&[
        "--ledger",
        &ledger_s,
        "gc",
        "--repo",
        &repo_s,
        "--state-dir",
        &state_s,
        "--tier",
        "safe",
    ])?;
    assert!(ok_safe, "gc safe failed: {err_safe}");
    let safe_json: serde_json::Value = serde_json::from_str(&safe_out)?;
    assert_eq!(safe_json["reclaimed_slots"], serde_json::json!(["slot-committed"]));
    assert_eq!(safe_json["skipped_active_slots"], serde_json::json!(["slot-active"]));
    assert_eq!(safe_json["reclaimed_targets"], serde_json::json!([]));
    assert!(state_dir.join("targets/slot-committed/warm.rlib").is_file());
    assert!(state_dir.join("targets/slot-active/warm.rlib").is_file());
    assert!(ledger.is_file());

    // 2. Tier 3 (`gc --tier destructive`) WITHOUT Human Gate MUST fail!
    let (ok_dest_no, _, err_dest_no) = run_orca(&[
        "--ledger",
        &ledger_s,
        "gc",
        "--repo",
        &repo_s,
        "--state-dir",
        &state_s,
        "--tier",
        "destructive",
    ])?;
    assert!(!ok_dest_no, "destructive gc without Human Gate must fail");
    assert!(err_dest_no.contains("Human Gate"));

    // 3. Approve Human Gate -> `gc --tier destructive` purges non-active `targets/slot-committed` while keeping `targets/slot-active`!
    let gc_hash = sha256_parts(&[b"gc_destructive", state_s.as_bytes()]);
    let (ok_ap, _, err_ap) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "run-gc",
        "deliver",
        "approve-gate",
        "--gate-id",
        "gate-gc-1",
        "--action-name",
        "gc_destructive",
        "--action-hash",
        &gc_hash,
        "--decided-by",
        "owner-alice",
    ])?;
    assert!(ok_ap, "approve-gate for gc failed: {err_ap}");

    let (ok_dest, dest_out, err_dest) = run_orca(&[
        "--ledger",
        &ledger_s,
        "gc",
        "--repo",
        &repo_s,
        "--state-dir",
        &state_s,
        "--tier",
        "destructive",
        "--gate-id",
        "gate-gc-1",
    ])?;
    assert!(ok_dest, "destructive gc with approved Human Gate failed: {err_dest}");
    let dest_json: serde_json::Value = serde_json::from_str(&dest_out)?;
    assert_eq!(dest_json["reclaimed_targets"], serde_json::json!(["slot-committed"]));
    assert_eq!(dest_json["preserved_targets"], serde_json::json!(["slot-active"]));
    assert!(!state_dir.join("targets/slot-committed").exists());
    assert!(state_dir.join("targets/slot-active/warm.rlib").is_file());

    Ok(())
}
