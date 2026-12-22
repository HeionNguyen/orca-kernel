use std::fs;
use std::process::Command;

use orca_types::{AuditFinding, FindingSeverity, OrcaError, OrcaResult};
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

fn make_finding(
    id: &str,
    stage: &str,
    rel_path: &str,
    severity: FindingSeverity,
    sym: &str,
) -> AuditFinding {
    AuditFinding {
        finding_id: id.to_string(),
        severity,
        stage_id: stage.to_string(),
        rel_path: rel_path.to_string(),
        symbol_hint: Some(sym.to_string()),
        obligation_id: None,
        description: format!("{sym} issue in {rel_path}"),
    }
}

#[test]
fn v070_p4_gate_1_multi_milestone_convergence_stacked_branches_and_context_compaction()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".orca"))?;
    fs::write(
        repo.join(".orca/policy.toml"),
        r#"schema_version = 2
project_name = "goal-demo"

[delivery]
mode = "pr_review"
base_branch = "main"
branch_template = "orca/{run_id}"
stacked_branches_for_goal = true

[goal]
max_wall_clock_mins = 120
max_rounds_per_milestone = 5
max_stagnant_rounds = 2
max_token_budget = 500000
compact_context_between_milestones = true
"#,
    )?;

    let ledger = tmp.path().join("kernel.sqlite");
    let repo_s = repo.display().to_string();
    let ledger_s = ledger.display().to_string();

    // 1. Start a 2-milestone Goal Supervisor run (`Slice 10`, `Slice 11`).
    let (ok, start_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "start",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-slices",
        "--title",
        "Deliver Slice 10 and Slice 11",
        "--milestones",
        "Slice 10,Slice 11",
    ])?;
    assert!(ok, "goal start failed: {err}");
    let started: serde_json::Value = serde_json::from_str(&start_out)?;
    assert_eq!(started["goal"]["status"], "active");
    assert_eq!(started["goal"]["total_milestones"], 2);
    let m0_branch = started["milestones"][0]["branch_name"]
        .as_str()
        .ok_or_else(|| OrcaError::Internal("missing m0 branch_name".to_string()))?
        .to_string();
    assert_eq!(started["milestones"][0]["base_branch"], "main");
    assert_eq!(started["milestones"][1]["base_branch"], m0_branch);

    // 2. Milestone 0 Round 1: V(1)=(2,1,1) -> CompileQuotientFix.
    let (ok, r1_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "tick",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-slices",
        "--p0",
        "2",
        "--p1",
        "1",
        "--failed-oracles",
        "1",
        "--tokens-delta",
        "15000",
    ])?;
    assert!(ok, "goal tick r1 failed: {err}");
    let r1: serde_json::Value = serde_json::from_str(&r1_out)?;
    assert_eq!(r1["action"], "compile_quotient_fix");
    assert_eq!(r1["active_milestone"]["stagnant_rounds"], 0);

    // 3. Milestone 0 Round 2: strict Lyapunov decrease V(2)=(1,0,0) < V(1)=(2,1,1) -> stagnant_rounds stays 0!
    let (ok, r2_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "tick",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-slices",
        "--p0",
        "1",
        "--p1",
        "0",
        "--failed-oracles",
        "0",
        "--tokens-delta",
        "12000",
    ])?;
    assert!(ok, "goal tick r2 failed: {err}");
    let r2: serde_json::Value = serde_json::from_str(&r2_out)?;
    assert_eq!(r2["action"], "compile_quotient_fix");
    assert_eq!(r2["active_milestone"]["stagnant_rounds"], 0);

    // 4. Milestone 0 Round 3: Done Predicate G(m0) satisfied -> advances to Milestone 1 with Stacked Branch + Compact Handoff!
    let (ok, adv_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "tick",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-slices",
        "--passed",
        "--commit-sha",
        "sha-m0-verified",
        "--tokens-delta",
        "10000",
    ])?;
    assert!(ok, "goal tick advance failed: {err}");
    let adv: serde_json::Value = serde_json::from_str(&adv_out)?;
    assert_eq!(adv["action"], "advance_next_milestone");
    assert_eq!(adv["goal"]["current_milestone_index"], 1);
    assert_eq!(adv["goal"]["last_good_commit_sha"], "sha-m0-verified");
    assert_eq!(adv["active_milestone"]["milestone_id"], "Slice 11");
    assert_eq!(adv["active_milestone"]["base_branch"], m0_branch);
    let handoff = adv["compact_handoff_context"]
        .as_str()
        .ok_or_else(|| OrcaError::Internal("expected compact_handoff_context".to_string()))?;
    assert!(handoff.contains("GOAL_HANDOFF"));
    assert!(handoff.contains("sha-m0-verified"));
    assert!(handoff.contains(&m0_branch));

    // 5. Milestone 1 passes -> Goal Completed & SHA-256 event hash chain stays 100% valid!
    let (ok, done_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "tick",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-slices",
        "--passed",
        "--commit-sha",
        "sha-m1-verified",
        "--tokens-delta",
        "8000",
    ])?;
    assert!(ok, "goal tick final failed: {err}");
    let done: serde_json::Value = serde_json::from_str(&done_out)?;
    assert_eq!(done["action"], "goal_completed");
    assert_eq!(done["goal"]["status"], "completed");
    assert_eq!(done["goal"]["elapsed_tokens"], 45000);

    let (ok_vl, _, err_vl) = run_orca(&["--ledger", &ledger_s, "verify-ledger"])?;
    assert!(ok_vl, "verify-ledger failed: {err_vl}");

    Ok(())
}

#[test]
fn v070_p4_gate_2_lyapunov_stagnation_oscillation_and_token_budget_circuit_breakers()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".orca"))?;
    fs::write(
        repo.join(".orca/policy.toml"),
        r#"schema_version = 2
project_name = "breaker-demo"

[goal]
max_wall_clock_mins = 60
max_rounds_per_milestone = 6
max_stagnant_rounds = 2
max_token_budget = 1000
"#,
    )?;
    let ledger = tmp.path().join("kernel.sqlite");
    let repo_s = repo.display().to_string();
    let ledger_s = ledger.display().to_string();

    // --- Subtest A: Lyapunov Stagnation Circuit Breaker (2 consecutive non-improving rounds) ---
    let (ok, _, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "start",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-stag",
        "--title",
        "Stagnation test",
        "--milestones",
        "M1",
    ])?;
    assert!(ok, "start g-stag failed: {err}");

    // R1: V=(2,0,0), R2: V=(2,1,0) [stagnant=1], R3: V=(2,1,0) [stagnant=2 -> TRIP!]
    let _ = run_orca(&[
        "--ledger", &ledger_s, "goal", "tick", "--repo", &repo_s, "--goal-id", "g-stag", "--p0", "2", "--p1", "0",
    ])?;
    let (_, r2_s, _) = run_orca(&[
        "--ledger", &ledger_s, "goal", "tick", "--repo", &repo_s, "--goal-id", "g-stag", "--p0", "2", "--p1", "1",
    ])?;
    let r2: serde_json::Value = serde_json::from_str(&r2_s)?;
    assert_eq!(r2["action"], "compile_quotient_fix");
    assert_eq!(r2["active_milestone"]["stagnant_rounds"], 1);

    let (ok, r3_s, err) = run_orca(&[
        "--ledger", &ledger_s, "goal", "tick", "--repo", &repo_s, "--goal-id", "g-stag", "--p0", "2", "--p1", "1",
    ])?;
    assert!(ok, "tick r3 failed: {err}");
    let r3: serde_json::Value = serde_json::from_str(&r3_s)?;
    assert_eq!(r3["action"], "paused_circuit_breaker");
    assert_eq!(r3["circuit_breaker"], "lyapunov_stagnation");
    assert_eq!(r3["goal"]["status"], "paused_for_human");

    // --- Subtest B: Oscillation Circuit Breaker (H(3) == H(1) ping-pong loop!) ---
    let (ok, _, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "start",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-osc",
        "--title",
        "Oscillation test",
        "--milestones",
        "M1",
    ])?;
    assert!(ok, "start g-osc failed: {err}");

    let f_ab = tmp.path().join("findings_ab.json");
    let f_b = tmp.path().join("findings_b.json");
    fs::write(
        &f_ab,
        serde_json::to_vec_pretty(&vec![
            make_finding("F1", "s1", "src/a.rs", FindingSeverity::P0, "borrow"),
            make_finding("F2", "s1", "src/b.rs", FindingSeverity::P0, "lifetime"),
        ])?,
    )?;
    fs::write(
        &f_b,
        serde_json::to_vec_pretty(&vec![make_finding(
            "F2",
            "s1",
            "src/b.rs",
            FindingSeverity::P0,
            "lifetime",
        )])?,
    )?;

    // R1: [A, B] -> H(1); R2: [B] -> H(2) improved; R3: [A, B] -> H(3) == H(1) => IMMEDIATE OSCILLATION TRIP!
    let _ = run_orca(&[
        "--ledger", &ledger_s, "goal", "tick", "--repo", &repo_s, "--goal-id", "g-osc",
        "--findings", &f_ab.display().to_string(),
    ])?;
    let (_, osc2_s, _) = run_orca(&[
        "--ledger", &ledger_s, "goal", "tick", "--repo", &repo_s, "--goal-id", "g-osc",
        "--findings", &f_b.display().to_string(),
    ])?;
    let osc2: serde_json::Value = serde_json::from_str(&osc2_s)?;
    assert_eq!(osc2["action"], "compile_quotient_fix");

    let (ok, osc3_s, err) = run_orca(&[
        "--ledger", &ledger_s, "goal", "tick", "--repo", &repo_s, "--goal-id", "g-osc",
        "--findings", &f_ab.display().to_string(),
    ])?;
    assert!(ok, "osc3 tick failed: {err}");
    let osc3: serde_json::Value = serde_json::from_str(&osc3_s)?;
    assert_eq!(osc3["action"], "paused_circuit_breaker");
    assert_eq!(osc3["circuit_breaker"], "oscillation_detected");

    // --- Subtest C: Token Budget Envelope Circuit Breaker ---
    let (ok, _, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "start",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-tok",
        "--title",
        "Token budget test",
        "--milestones",
        "M1",
    ])?;
    assert!(ok, "start g-tok failed: {err}");
    let (ok, tok_s, err) = run_orca(&[
        "--ledger", &ledger_s, "goal", "tick", "--repo", &repo_s, "--goal-id", "g-tok",
        "--tokens-delta", "1200",
    ])?;
    assert!(ok, "tok tick failed: {err}");
    let tok: serde_json::Value = serde_json::from_str(&tok_s)?;
    assert_eq!(tok["action"], "paused_circuit_breaker");
    assert_eq!(tok["circuit_breaker"], "token_budget_exceeded");

    Ok(())
}

#[test]
fn v070_p4_gate_3_pause_resume_durability_across_restarts() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".orca"))?;
    let ledger = tmp.path().join("kernel.sqlite");
    let repo_s = repo.display().to_string();
    let ledger_s = ledger.display().to_string();

    let (ok, _, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "start",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-resume",
        "--title",
        "Durable Pause/Resume",
        "--milestones",
        "M1",
    ])?;
    assert!(ok, "start failed: {err}");

    let (ok, pause_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "pause",
        "--goal-id",
        "g-resume",
        "--reason",
        "owner checking architecture",
    ])?;
    assert!(ok, "pause failed: {err}");
    let paused: serde_json::Value = serde_json::from_str(&pause_out)?;
    assert_eq!(paused["status"], "paused_for_human");
    assert_eq!(paused["pause_reason"], "human_requested_pause");

    let (ok, resume_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "resume",
        "--goal-id",
        "g-resume",
        "--reset-stagnation",
    ])?;
    assert!(ok, "resume failed: {err}");
    let resumed: serde_json::Value = serde_json::from_str(&resume_out)?;
    assert_eq!(resumed["status"], "active");

    let (ok, done_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "tick",
        "--repo",
        &repo_s,
        "--goal-id",
        "g-resume",
        "--passed",
        "--commit-sha",
        "sha-resumed-ok",
    ])?;
    assert!(ok, "post-resume tick failed: {err}");
    let done: serde_json::Value = serde_json::from_str(&done_out)?;
    assert_eq!(done["action"], "goal_completed");

    let (ok, st_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "goal",
        "status",
        "--goal-id",
        "g-resume",
    ])?;
    assert!(ok, "goal status failed: {err}");
    let st: serde_json::Value = serde_json::from_str(&st_out)?;
    assert_eq!(st["goal"]["status"], "completed");
    assert_eq!(st["milestones"][0]["completed_commit_sha"], "sha-resumed-ok");

    Ok(())
}
