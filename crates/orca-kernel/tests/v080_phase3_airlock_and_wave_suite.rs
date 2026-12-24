use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_engine::KernelEngine;
use orca_types::{
    AssumeGuarantee, AssuranceTier, BarrierPolicy, BarrierStatus, ContractIR,
    DEFAULT_HELD_OUT_PREFIX, DEFAULT_STAGE_LEASE_PATH, FrameSpec, ObligationIR, OracleSpec,
    OrcaError, OrcaResult, StageContract, now_epoch_ms,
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

fn init_test_git_repo(repo: &Path) -> OrcaResult<String> {
    fs::create_dir_all(repo.join("crates/a/src"))?;
    fs::create_dir_all(repo.join("crates/b/src"))?;
    fs::create_dir_all(repo.join("held_out_tests"))?;

    fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() -> u32 { 1 }\n")?;
    fs::write(repo.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 2 }\n")?;
    fs::write(
        repo.join("held_out_tests/check_a.sh"),
        "#!/bin/sh\ngrep -q '42' crates/a/src/lib.rs\n",
    )?;
    fs::write(
        repo.join("held_out_tests/check_b.sh"),
        "#!/bin/sh\ngrep -q '99' crates/b/src/lib.rs\n",
    )?;
    fs::write(
        repo.join(".gitignore"),
        ".orca/state/\n.orca/stage-lease.json\n",
    )?;

    git_cmd(repo, &["init", "-b", "main"])?;
    git_cmd(repo, &["config", "user.email", "test@orca-kernel.local"])?;
    git_cmd(repo, &["config", "user.name", "Orca Test"])?;
    git_cmd(repo, &["add", "."])?;
    git_cmd(repo, &["commit", "-m", "initial base"])?;
    git_cmd(repo, &["rev-parse", "HEAD"])
}

fn build_two_stage_contract(base_sha: &str) -> OrcaResult<ContractIR> {
    let stage_a = StageContract {
        stage_id: "stage-a".to_string(),
        wave_index: 0,
        crate_name: "a".to_string(),
        objective: "Update crate a to return 42".to_string(),
        frame: FrameSpec::new(
            vec!["crates/a".to_string()],
            vec!["crates/a".to_string()],
            vec!["crates/b".to_string()],
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
        )?,
        assume_guarantee: AssumeGuarantee {
            assumes: vec!["clean base".to_string()],
            guarantees: vec!["a() returns 42".to_string()],
        },
        obligations: vec![
            ObligationIR {
                obligation_id: "obl-a-pub".to_string(),
                description: "public check a".to_string(),
                oracle_id: "orc-a-pub".to_string(),
                required: true,
            },
            ObligationIR {
                obligation_id: "obl-a-ho".to_string(),
                description: "held-out check a".to_string(),
                oracle_id: "orc-a-ho".to_string(),
                required: true,
            },
        ],
        oracles: vec![
            OracleSpec {
                oracle_id: "orc-a-pub".to_string(),
                command: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "grep -q 'pub fn a' crates/a/src/lib.rs".to_string(),
                ],
                timeout_secs: 15,
                is_held_out: false,
            },
            OracleSpec {
                oracle_id: "orc-a-ho".to_string(),
                command: vec![
                    "sh".to_string(),
                    "held_out_tests/check_a.sh".to_string(),
                ],
                timeout_secs: 15,
                is_held_out: true,
            },
        ],
        tier: AssuranceTier::Tier2Standard,
    };

    let stage_b = StageContract {
        stage_id: "stage-b".to_string(),
        wave_index: 0,
        crate_name: "b".to_string(),
        objective: "Update crate b to return 99".to_string(),
        frame: FrameSpec::new(
            vec!["crates/b".to_string()],
            vec!["crates/b".to_string()],
            vec!["crates/a".to_string()],
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
        )?,
        assume_guarantee: AssumeGuarantee {
            assumes: vec!["clean base".to_string()],
            guarantees: vec!["b() returns 99".to_string()],
        },
        obligations: vec![ObligationIR {
            obligation_id: "obl-b-ho".to_string(),
            description: "held-out check b".to_string(),
            oracle_id: "orc-b-ho".to_string(),
            required: true,
        }],
        oracles: vec![OracleSpec {
            oracle_id: "orc-b-ho".to_string(),
            command: vec![
                "sh".to_string(),
                "held_out_tests/check_b.sh".to_string(),
            ],
            timeout_secs: 15,
            is_held_out: true,
        }],
        tier: AssuranceTier::Tier2Standard,
    };

    ContractIR::new(
        "slice-p3-airlock".to_string(),
        1,
        base_sha.to_string(),
        vec![stage_a, stage_b],
    )
}

#[test]
fn phase3_airlock_verify_worktree_and_wave_integrate_e2e_on_real_git_worktrees() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let wt_a = tmp.path().join("wt-stage-a");
    let wt_b = tmp.path().join("wt-stage-b");
    let base_sha = init_test_git_repo(&main_repo)?;

    // Provision 2 real Git worktrees (simulating StablyAI Orca CoW Git Worktrees).
    git_cmd(
        &main_repo,
        &["worktree", "add", "-b", "worker-a", &wt_a.to_string_lossy(), &base_sha],
    )?;
    git_cmd(
        &main_repo,
        &["worktree", "add", "-b", "worker-b", &wt_b.to_string_lossy(), &base_sha],
    )?;

    // Place `.orca/stage-lease.json` in both worktrees — Airlock MUST ignore it!
    fs::create_dir_all(wt_a.join(".orca"))?;
    fs::write(wt_a.join(DEFAULT_STAGE_LEASE_PATH), "{\"lease\":\"a\"}\n")?;
    fs::create_dir_all(wt_b.join(".orca"))?;
    fs::write(wt_b.join(DEFAULT_STAGE_LEASE_PATH), "{\"lease\":\"b\"}\n")?;

    // Workers make valid disjoint edits inside their frames.
    fs::write(wt_a.join("crates/a/src/lib.rs"), "pub fn a() -> u32 { 42 }\n")?;
    fs::write(wt_b.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 99 }\n")?;

    let contract = build_two_stage_contract(&base_sha)?;
    let contract_path = tmp.path().join("contract.ir.json");
    fs::write(&contract_path, serde_json::to_vec_pretty(&contract)?)?;

    // Open a real SQLite WAL ledger + EXACTLY-ONCE wave barrier for both tasks!
    let ledger_path = main_repo.join(".orca/state/kernel.sqlite");
    let engine = KernelEngine::open(&ledger_path)?;
    engine.create_run("run-p3", &contract.contract_hash())?;
    engine.open_wave_barrier("barrier-w0", "run-p3", 0, 2, BarrierPolicy::AllMustPass)?;
    engine.enqueue_task("task-a", "run-p3", "barrier-w0", "worker", 10, 3)?;
    engine.enqueue_task("task-b", "run-p3", "barrier-w0", "worker", 10, 3)?;
    let now = now_epoch_ms();
    assert!(engine.dispatch_next_ready("worker", now)?.is_some());
    assert!(engine.dispatch_next_ready("worker", now)?.is_some());

    let rc_a = tmp.path().join("receipt-a.json");
    let rc_b = tmp.path().join("receipt-b.json");
    let link_a = tmp.path().join("link-a.json");

    // 1. Run `orca-kernel verify-worktree` on BOTH worktrees.
    for (stage, wt, task_id, rc_out, extra_link) in [
        ("stage-a", &wt_a, "task-a", &rc_a, Some(&link_a)),
        ("stage-b", &wt_b, "task-b", &rc_b, None),
    ] {
        let mut args = vec![
            "--ledger".to_string(),
            ledger_path.to_string_lossy().to_string(),
            "--run-id".to_string(),
            "run-p3".to_string(),
            "verify-worktree".to_string(),
            "--repo".to_string(),
            main_repo.to_string_lossy().to_string(),
            "--worktree".to_string(),
            wt.to_string_lossy().to_string(),
            "--stage".to_string(),
            stage.to_string(),
            "--contract".to_string(),
            contract_path.to_string_lossy().to_string(),
            "--base-sha".to_string(),
            base_sha.clone(),
            "--task-id".to_string(),
            task_id.to_string(),
            "--receipt-out".to_string(),
            rc_out.to_string_lossy().to_string(),
        ];
        if let Some(lp) = extra_link {
            args.push("--link-out".to_string());
            args.push(lp.to_string_lossy().to_string());
        }
        let out = Command::new(orca_bin()).args(&args).output()?;
        assert!(
            out.status.success(),
            "verify-worktree {stage} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(parsed["verdict"], "admitted");
        assert_eq!(parsed["held_out_immutable"], true);
        assert!(rc_out.is_file());
    }
    assert!(link_a.is_file());

    // Barrier MUST have fired atomically once both stages settled!
    let barrier = engine.get_barrier("barrier-w0")?;
    assert_eq!(barrier.settled_count, 2);
    assert_eq!(barrier.passed_count, 2);
    assert_eq!(barrier.status, BarrierStatus::Fired);

    // 2. Run `orca-kernel wave integrate` -> creates non-protected branch `orca/run-p3` and commits disjoint wave!
    let wave_out = Command::new(orca_bin())
        .args([
            "--run-id",
            "run-p3",
            "wave",
            "integrate",
            "--repo",
            &main_repo.to_string_lossy(),
            "--wave",
            "0",
            "--contract",
            &contract_path.to_string_lossy(),
            "--worktree",
            &format!("stage-a={}", wt_a.display()),
            "--worktree",
            &format!("stage-b={}", wt_b.display()),
            "--receipt",
            &format!("stage-a={}", rc_a.display()),
            "--receipt",
            &format!("stage-b={}", rc_b.display()),
        ])
        .output()?;
    assert!(
        wave_out.status.success(),
        "wave integrate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&wave_out.stdout),
        String::from_utf8_lossy(&wave_out.stderr)
    );
    let wave_json: serde_json::Value = serde_json::from_slice(&wave_out.stdout)?;
    assert_eq!(wave_json["status"], "integrated");
    assert_eq!(wave_json["stage_count"], 2);
    assert_eq!(wave_json["branch"], "orca/run-p3");

    // Verify both edits landed on `orca/run-p3`, while `main` remains untouched at `base_sha`!
    assert_eq!(
        fs::read_to_string(main_repo.join("crates/a/src/lib.rs"))?,
        "pub fn a() -> u32 { 42 }\n"
    );
    assert_eq!(
        fs::read_to_string(main_repo.join("crates/b/src/lib.rs"))?,
        "pub fn b() -> u32 { 99 }\n"
    );
    assert_eq!(git_cmd(&main_repo, &["rev-parse", "main"])?, base_sha);
    assert_ne!(git_cmd(&main_repo, &["rev-parse", "orca/run-p3"])?, base_sha);

    // Zero external vault directories created!
    assert!(!main_repo.join(".orca/vaults").exists());
    assert!(!main_repo.join(".orca/state/vaults").exists());

    Ok(())
}

#[test]
fn phase3_airlock_rejects_out_of_frame_held_out_tamper_and_post_verify_toctou() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let wt_a = tmp.path().join("wt-rogue");
    let wt_b = tmp.path().join("wt-b");
    let base_sha = init_test_git_repo(&main_repo)?;
    git_cmd(
        &main_repo,
        &["worktree", "add", "-b", "rogue-a", &wt_a.to_string_lossy(), &base_sha],
    )?;
    git_cmd(
        &main_repo,
        &["worktree", "add", "-b", "clean-b", &wt_b.to_string_lossy(), &base_sha],
    )?;

    let contract = build_two_stage_contract(&base_sha)?;
    let contract_path = tmp.path().join("contract.ir.json");
    fs::write(&contract_path, serde_json::to_vec_pretty(&contract)?)?;

    // Case 1: Out-of-frame edit (`crates/b/src/lib.rs` touched by stage-a) -> RejectedOutOfFrame + QuotientFix!
    fs::write(wt_a.join("crates/a/src/lib.rs"), "pub fn a() -> u32 { 42 }\n")?;
    fs::write(wt_a.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 666 }\n")?;
    let q_out = tmp.path().join("quotient-r2.json");
    let rc_bad = tmp.path().join("should-not-exist.json");
    let out_oof = Command::new(orca_bin())
        .args([
            "verify-worktree",
            "--repo",
            &main_repo.to_string_lossy(),
            "--worktree",
            &wt_a.to_string_lossy(),
            "--stage",
            "stage-a",
            "--contract",
            &contract_path.to_string_lossy(),
            "--base-sha",
            &base_sha,
            "--receipt-out",
            &rc_bad.to_string_lossy(),
            "--quotient-out",
            &q_out.to_string_lossy(),
        ])
        .output()?;
    assert!(!out_oof.status.success());
    let parsed_oof: serde_json::Value = serde_json::from_slice(&out_oof.stdout)?;
    assert_eq!(parsed_oof["verdict"], "rejected_frame_violation");
    assert!(!rc_bad.exists(), "TCB MUST NOT emit receipt on rejection");
    assert!(q_out.is_file(), "QuotientFix contract should be emitted");

    // Reset rogue crates/b edit.
    fs::write(wt_a.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 2 }\n")?;

    // Case 2: Held-Out Tamper (Axiom 2 — worker weakens held_out_tests/check_a.sh) -> RejectedHeldOutFailed!
    fs::write(wt_a.join("held_out_tests/check_a.sh"), "#!/bin/sh\nexit 0\n")?;
    let out_ho = Command::new(orca_bin())
        .args([
            "verify-worktree",
            "--repo",
            &main_repo.to_string_lossy(),
            "--worktree",
            &wt_a.to_string_lossy(),
            "--stage",
            "stage-a",
            "--contract",
            &contract_path.to_string_lossy(),
            "--base-sha",
            &base_sha,
            "--receipt-out",
            &rc_bad.to_string_lossy(),
        ])
        .output()?;
    assert!(!out_ho.status.success());
    let parsed_ho: serde_json::Value = serde_json::from_slice(&out_ho.stdout)?;
    assert_eq!(parsed_ho["verdict"], "rejected_held_out_failed");
    assert_eq!(parsed_ho["held_out_immutable"], false);
    assert!(!rc_bad.exists());

    // Restore held_out_tests/check_a.sh, mint valid receipts, then tamper AFTER verify-worktree (TOCTOU test!).
    fs::write(
        wt_a.join("held_out_tests/check_a.sh"),
        "#!/bin/sh\ngrep -q '42' crates/a/src/lib.rs\n",
    )?;
    fs::write(wt_b.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 99 }\n")?;
    let rc_a = tmp.path().join("rc-a.json");
    let rc_b = tmp.path().join("rc-b.json");
    for (stage, wt, rc) in [("stage-a", &wt_a, &rc_a), ("stage-b", &wt_b, &rc_b)] {
        let ok = Command::new(orca_bin())
            .args([
                "verify-worktree",
                "--repo",
                &main_repo.to_string_lossy(),
                "--worktree",
                &wt.to_string_lossy(),
                "--stage",
                stage,
                "--contract",
                &contract_path.to_string_lossy(),
                "--base-sha",
                &base_sha,
                "--receipt-out",
                &rc.to_string_lossy(),
            ])
            .output()?;
        assert!(ok.status.success());
    }

    // Tamper wt_a AFTER receipt was minted -> `wave integrate` MUST reject stale candidate (TOCTOU)!
    fs::write(
        wt_a.join("crates/a/src/lib.rs"),
        "pub fn a() -> u32 { 42 } // backdoor\n",
    )?;
    let toctou = Command::new(orca_bin())
        .args([
            "--run-id",
            "run-toctou",
            "wave",
            "integrate",
            "--repo",
            &main_repo.to_string_lossy(),
            "--wave",
            "0",
            "--contract",
            &contract_path.to_string_lossy(),
            "--worktree",
            &format!("stage-a={}", wt_a.display()),
            "--worktree",
            &format!("stage-b={}", wt_b.display()),
            "--receipt",
            &format!("stage-a={}", rc_a.display()),
            "--receipt",
            &format!("stage-b={}", rc_b.display()),
        ])
        .output()?;
    assert!(!toctou.status.success());
    assert!(
        String::from_utf8_lossy(&toctou.stderr).contains("RejectedStaleCandidate"),
        "expected RejectedStaleCandidate on TOCTOU tamper, got: {}",
        String::from_utf8_lossy(&toctou.stderr)
    );

    Ok(())
}

#[test]
fn phase3_mutating_bot_packs_no_longer_hold_mint_receipt_authority() -> OrcaResult<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| OrcaError::Internal("cannot resolve workspace root".into()))?;
    for role in ["core", "backend", "frontend"] {
        let raw = fs::read_to_string(root.join("bot-packs").join(role).join("role.json"))?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        let cmds: Vec<&str> = val["cli_subcommands"]
            .as_array()
            .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        assert!(
            !cmds.contains(&"mint-receipt"),
            "mutating pack '{role}' MUST NOT hold standalone mint-receipt authority"
        );
        assert!(
            cmds.contains(&"verify-worktree"),
            "mutating pack '{role}' should invoke TCB verify-worktree"
        );
    }
    Ok(())
}
