use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_contract::project_push_capsule_with_policy;
use orca_intel::StackedFactStore;
use orca_types::{
    AssumeGuarantee, AssuranceTier, AuditFileDiff, AuditShardKind, BudgetPolicy, ContractIR,
    FrameSpec, ObligationIR, OracleSpec, OrcaResult, RiskTier, StageContract, WorkspacePolicy,
};
use orca_verify::{compute_file_risk_profile, partition_directed_audit_shards_with_policy};
use tempfile::TempDir;

fn orca_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_orca-kernel"))
}

fn run_orca(args: &[&str]) -> OrcaResult<(bool, String, String)> {
    let out = Command::new(orca_bin()).args(args).output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    ))
}

fn run_git(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new("git").args(args).current_dir(repo).output()?;
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[test]
fn v050_gate_1_semantic_token_capsule_scales_with_model_window_and_folds_pull_handles()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("ws");
    fs::create_dir_all(repo.join("crates/demo/src"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/demo\"]\n",
    )?;
    fs::write(
        repo.join("crates/demo/Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;

    // Generate 8 distinct Rust modules so tight token budgets MUST fold whole file skeletons into Pull Handles.
    let mut mod_decls = String::new();
    for m in 0..8 {
        mod_decls.push_str(&format!("pub mod m{m};\n"));
        let mut src = format!("pub struct Service{m};\nimpl Service{m} {{\n");
        for f in 0..10 {
            src.push_str(&format!(
                "    pub fn compute_metric_{m}_{f}(&self, input_value: u64, multiplier: u64) -> u64 {{ input_value.saturating_mul(multiplier).saturating_add({f}) }}\n"
            ));
        }
        src.push_str("}\n");
        fs::write(repo.join(format!("crates/demo/src/m{m}.rs")), src)?;
    }
    fs::write(repo.join("crates/demo/src/lib.rs"), mod_decls)?;

    let db_path = tmp.path().join("facts.db");
    let store = StackedFactStore::open_base(&repo, &db_path)?;
    store.index_workspace()?;

    let contract = ContractIR::new(
        "slice-v050".into(),
        1,
        "0000000000000000000000000000000000000000".into(),
        vec![StageContract {
            stage_id: "stage-demo".into(),
            wave_index: 0,
            crate_name: "demo".into(),
            objective: "Optimize metrics pipeline".into(),
            frame: FrameSpec::new(
                vec!["crates/demo".into()],
                vec!["crates/demo".into()],
                vec!["Cargo.lock".into()],
                vec!["held_out_tests".into()],
            )?,
            assume_guarantee: AssumeGuarantee {
                assumes: vec!["clean workspace".into()],
                guarantees: vec!["metrics remain deterministic".into()],
            },
            obligations: vec![ObligationIR {
                obligation_id: "obl-demo".into(),
                description: "cargo test -p demo passes".into(),
                oracle_id: "orc-demo".into(),
                required: true,
            }],
            oracles: vec![OracleSpec {
                oracle_id: "orc-demo".into(),
                command: vec!["cargo".into(), "test".into(), "-p".into(), "demo".into()],
                timeout_secs: 60,
                is_held_out: false,
            }],
            tier: AssuranceTier::Tier1Fast,
        }],
    )?;

    // 1. Tight model context window -> enforces token_budget=1,200 and folds overflowing files into Pull Handles!
    let tight = BudgetPolicy {
        model_context_tokens: 40_000,
        capsule_token_ratio_bps: 300,
        capsule_soft_lines: 300,
        ..BudgetPolicy::default()
    };
    let cap_tight = project_push_capsule_with_policy(
        &contract,
        "stage-demo",
        &store,
        None,
        &[],
        &tight,
        None,
    )?;
    assert_eq!(cap_tight.token_budget, 1_200);
    assert!(
        cap_tight.estimated_tokens <= cap_tight.token_budget,
        "tight capsule estimated_tokens ({}) must stay <= token_budget ({})",
        cap_tight.estimated_tokens,
        cap_tight.token_budget
    );
    assert!(
        cap_tight.elided_semantic_units >= 1,
        "expected overflowing AST file units to fold cleanly into Pull Handles"
    );
    assert!(
        cap_tight
            .markdown
            .contains("pull via `orca-kernel lens --mode skeleton"),
        "expected Pull Handle in tight capsule:\n{}",
        cap_tight.markdown
    );

    // 2. Large 1M-token model context window -> scales organically without hitting a hardcoded 400L ceiling!
    let wide = BudgetPolicy {
        model_context_tokens: 1_000_000,
        capsule_token_ratio_bps: 300,
        capsule_soft_lines: 800,
        ..BudgetPolicy::default()
    };
    let cap_wide = project_push_capsule_with_policy(
        &contract,
        "stage-demo",
        &store,
        None,
        &[],
        &wide,
        None,
    )?;
    assert_eq!(cap_wide.token_budget, 30_000);
    assert_eq!(cap_wide.elided_semantic_units, 0);
    assert!(cap_wide.total_lines > cap_tight.total_lines);

    Ok(())
}

#[test]
fn v050_gate_2_risk_weighted_audit_scoring_and_atomic_hunk_pull_handles() -> OrcaResult<()> {
    let policy = WorkspacePolicy::neutral_default();

    let high_risk_file = AuditFileDiff {
        rel_path: "crates/engine/src/rt/shm.rs".into(),
        crate_name: "engine".into(),
        tier_tag: "domain".into(),
        added_lines: 12,
        removed_lines: 0,
        hunks_u3: vec![
            "@@ -10,3 +10,12 @@\n+pub fn claim(&self) {\n+    let _ = self.flag.fetch_add(1, Ordering::AcqRel);\n+    unsafe { std::ptr::write_bytes(self.ptr, 0, 1); }\n+}\n".into(),
        ],
    };

    let low_risk_file = AuditFileDiff {
        rel_path: "crates/util/src/format.rs".into(),
        crate_name: "util".into(),
        tier_tag: "domain".into(),
        added_lines: 4,
        removed_lines: 0,
        hunks_u3: vec![
            "@@ -1,2 +1,6 @@\n+pub fn label(n: u32) -> String {\n+    format!(\"item-{n}\")\n+}\n"
                .into(),
        ],
    };

    // 1. Direct RiskScore verification: unsafe + RT/concurrency >> plain formatting.
    let high_prof = compute_file_risk_profile(&high_risk_file, &policy, None, &[], None);
    let low_prof = compute_file_risk_profile(&low_risk_file, &policy, None, &[], None);
    assert!(high_prof.has_unsafe_or_ffi);
    assert!(high_prof.is_rt_or_concurrency);
    assert_eq!(high_prof.risk_tier, RiskTier::High);
    assert!(high_prof.risk_score >= 65);
    assert_eq!(low_prof.risk_tier, RiskTier::Low);
    assert!(low_prof.risk_score < 20);

    // 2. Partition into separate shards (via distinct topology rules) -> High-risk shard MUST sort first & get +25% token headroom!
    let mut split_policy = WorkspacePolicy::neutral_default();
    split_policy.topology.rules.push(orca_types::TopologyRule {
        crate_patterns: vec!["engine".into()],
        path_patterns: vec![],
        tier_tag: "realtime".into(),
        owner_role: "rt-team".into(),
        provenance: None,
    });
    split_policy.topology.rules.push(orca_types::TopologyRule {
        crate_patterns: vec!["util".into()],
        path_patterns: vec![],
        tier_tag: "helpers".into(),
        owner_role: "util-team".into(),
        provenance: None,
    });

    let shards = partition_directed_audit_shards_with_policy(
        &[low_risk_file, high_risk_file],
        None,
        None,
        &[],
        None,
        &split_policy,
        None,
    );
    let domain_shards: Vec<_> = shards
        .iter()
        .filter(|s| s.kind == AuditShardKind::Domain)
        .collect();
    assert_eq!(domain_shards.len(), 2);
    assert_eq!(
        domain_shards[0].tier_tag, "realtime",
        "highest-risk shard MUST be prioritized first"
    );
    assert_eq!(domain_shards[0].risk_tier, RiskTier::High);
    assert!(
        domain_shards[0].token_budget > domain_shards[1].token_budget,
        "High-risk shard ({}) should receive +25% token headroom over Low-risk shard ({})",
        domain_shards[0].token_budget,
        domain_shards[1].token_budget
    );

    // 3. Atomic hunk Pull Handle test under tight token budget (ZERO mid-hunk truncation!).
    let mut tight_policy = WorkspacePolicy::neutral_default();
    tight_policy.budgets.model_context_tokens = 20_000;
    tight_policy.budgets.shard_token_ratio_bps = 1000; // 2,000 token floor
    let mut big_hunks = Vec::new();
    for h in 0..12 {
        let mut hunk = format!("@@ -{},3 +{},25 @@\n", h * 30 + 1, h * 30 + 1);
        for l in 0..25 {
            hunk.push_str(&format!(
                "+    let computed_intermediate_value_{h}_{l} = compute_something_with_long_name({h}, {l});\n"
            ));
        }
        big_hunks.push(hunk);
    }
    let big_file = AuditFileDiff {
        rel_path: "crates/big/src/lib.rs".into(),
        crate_name: "big".into(),
        tier_tag: "domain".into(),
        added_lines: 300,
        removed_lines: 0,
        hunks_u3: big_hunks,
    };
    let tight_shards = partition_directed_audit_shards_with_policy(
        &[big_file],
        None,
        None,
        &[],
        None,
        &tight_policy,
        None,
    );
    let d0 = &tight_shards[0];
    assert!(d0.elided_units >= 1, "overflowing hunks must fold into Pull Handles");
    assert!(
        d0.markdown
            .contains("pull via `orca-kernel lens --mode range --query crates/big/src/lib.rs:"),
        "expected atomic hunk Pull Handle:\n{}",
        d0.markdown
    );
    assert!(d0.estimated_tokens <= d0.token_budget);

    // 4. End-to-end CLI `audit-shard --out-dir` writes risk & token fields into `summary.json`.
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("crates/rt/src/rt"))?;
    run_git(&repo, &["init", "-q"])?;
    run_git(&repo, &["config", "user.email", "dev@orca.local"])?;
    run_git(&repo, &["config", "user.name", "Orca Dev"])?;
    fs::write(repo.join("crates/rt/src/rt/buf.rs"), "pub fn init() {}\n")?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    fs::write(
        repo.join("crates/rt/src/rt/buf.rs"),
        "pub fn init(p: *mut u8) { unsafe { std::ptr::write_bytes(p, 0, 1); } }\n",
    )?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "rt unsafe"])?;
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    let out_dir = tmp.path().join("shards");
    let (ok, stdout, stderr) = run_orca(&[
        "audit-shard",
        "--repo",
        &repo.display().to_string(),
        "--base",
        &base_sha,
        "--head",
        &head_sha,
        "--out-dir",
        &out_dir.display().to_string(),
    ])?;
    assert!(ok, "CLI audit-shard failed: {stderr}");
    let summary: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(summary["high_risk_shards"], 1);
    assert!(summary["peak_estimated_tokens"].as_u64().unwrap_or(0) > 0);
    assert_eq!(summary["shards"][0]["risk_tier"], "high");

    Ok(())
}

#[test]
fn v050_gate_3_closed_loop_aimd_rfc6298_rto_amdahl_plan_and_barrier_cli() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let ledger = tmp.path().join("kernel.sqlite");
    let ledger_s = ledger.display().to_string();
    let repo_s = repo.display().to_string();

    // 1. `schedule status` initializes AIMD W(t) from host parallelism and RFC 6298 initial RTO.
    let (ok, out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "run-v050",
        "schedule",
        "status",
        "--repo",
        &repo_s,
        "--domain",
        "llm-test",
    ])?;
    assert!(ok, "schedule status failed: {err}");
    let s0: serde_json::Value = serde_json::from_str(&out)?;
    let init_cap = s0["capacity"]["current_cap"].as_u64().unwrap_or(0);
    assert!(init_cap >= 2);
    assert_eq!(s0["rto"]["sample_count"], 0);
    assert_eq!(s0["rto"]["rto_ms"], 90_000);

    // 2. `schedule feedback --outcome quota_429 --observed-ms 30000`:
    //    AIMD Multiplicative Decrease (`cap / 2`) + RFC 6298 first sample (`SRTT=30000, RTTVAR=15000, RTO=90000`).
    let (ok, out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "run-v050",
        "schedule",
        "feedback",
        "--repo",
        &repo_s,
        "--domain",
        "llm-test",
        "--outcome",
        "quota_429",
        "--observed-ms",
        "30000",
    ])?;
    assert!(ok, "schedule feedback 429 failed: {err}");
    let s1: serde_json::Value = serde_json::from_str(&out)?;
    let cap_after_429 = s1["capacity"]["current_cap"].as_u64().unwrap_or(0);
    assert_eq!(cap_after_429, (init_cap / 2).max(1));
    assert_eq!(s1["rto"]["sample_count"], 1);
    assert_eq!(s1["rto"]["srtt_ms"], 30_000);
    assert_eq!(s1["rto"]["rttvar_ms"], 15_000);
    assert_eq!(s1["rto"]["rto_ms"], 90_000);

    // 3. `schedule feedback --outcome clean --observed-ms 40000`:
    //    AIMD Additive Increase (`+1`) + RFC 6298 second sample (`RTTVAR=13750, SRTT=31250, RTO=86250`).
    let (ok, out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "run-v050",
        "schedule",
        "feedback",
        "--repo",
        &repo_s,
        "--domain",
        "llm-test",
        "--outcome",
        "clean",
        "--observed-ms",
        "40000",
    ])?;
    assert!(ok, "schedule feedback clean failed: {err}");
    let s2: serde_json::Value = serde_json::from_str(&out)?;
    let cap_after_clean = s2["capacity"]["current_cap"].as_u64().unwrap_or(0);
    assert_eq!(cap_after_clean, (cap_after_429 + 1).min(init_cap));
    assert_eq!(s2["rto"]["sample_count"], 2);
    assert_eq!(s2["rto"]["srtt_ms"], 31_250);
    assert_eq!(s2["rto"]["rttvar_ms"], 13_750);
    assert_eq!(s2["rto"]["rto_ms"], 86_250);

    // 4. `schedule plan`: 2-stage parallel wave with 31.25s SRTT & 8s spawn overhead -> Amdahl selects `fan_out_pods`!
    let contract = ContractIR::new(
        "slice-plan".into(),
        1,
        "0000000000000000000000000000000000000000".into(),
        vec![
            StageContract {
                stage_id: "stage-w0".into(),
                wave_index: 0,
                crate_name: "proto".into(),
                objective: "shared types".into(),
                frame: FrameSpec::new(
                    vec!["crates/proto".into()],
                    vec!["crates/proto".into()],
                    vec![],
                    vec!["held_out_tests".into()],
                )?,
                assume_guarantee: AssumeGuarantee {
                    assumes: vec![],
                    guarantees: vec!["ok".into()],
                },
                obligations: vec![ObligationIR {
                    obligation_id: "o0".into(),
                    description: "test".into(),
                    oracle_id: "r0".into(),
                    required: true,
                }],
                oracles: vec![OracleSpec {
                    oracle_id: "r0".into(),
                    command: vec!["cargo".into(), "test".into()],
                    timeout_secs: 60,
                    is_held_out: false,
                }],
                tier: AssuranceTier::Tier1Fast,
            },
            StageContract {
                stage_id: "stage-w1-a".into(),
                wave_index: 1,
                crate_name: "backend".into(),
                objective: "engine".into(),
                frame: FrameSpec::new(
                    vec!["crates/backend".into()],
                    vec!["crates/backend".into()],
                    vec![],
                    vec!["held_out_tests".into()],
                )?,
                assume_guarantee: AssumeGuarantee {
                    assumes: vec![],
                    guarantees: vec!["ok".into()],
                },
                obligations: vec![ObligationIR {
                    obligation_id: "o1".into(),
                    description: "test".into(),
                    oracle_id: "r1".into(),
                    required: true,
                }],
                oracles: vec![OracleSpec {
                    oracle_id: "r1".into(),
                    command: vec!["cargo".into(), "test".into()],
                    timeout_secs: 60,
                    is_held_out: false,
                }],
                tier: AssuranceTier::Tier2Standard,
            },
            StageContract {
                stage_id: "stage-w1-b".into(),
                wave_index: 1,
                crate_name: "ui".into(),
                objective: "views".into(),
                frame: FrameSpec::new(
                    vec!["crates/ui".into()],
                    vec!["crates/ui".into()],
                    vec![],
                    vec!["held_out_tests".into()],
                )?,
                assume_guarantee: AssumeGuarantee {
                    assumes: vec![],
                    guarantees: vec!["ok".into()],
                },
                obligations: vec![ObligationIR {
                    obligation_id: "o2".into(),
                    description: "test".into(),
                    oracle_id: "r2".into(),
                    required: true,
                }],
                oracles: vec![OracleSpec {
                    oracle_id: "r2".into(),
                    command: vec!["cargo".into(), "test".into()],
                    timeout_secs: 60,
                    is_held_out: false,
                }],
                tier: AssuranceTier::Tier2Standard,
            },
        ],
    )?;
    let contract_path = tmp.path().join("contract.json");
    fs::write(&contract_path, serde_json::to_vec_pretty(&contract)?)?;

    let (ok, plan_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "schedule",
        "plan",
        "--repo",
        &repo_s,
        "--contract",
        &contract_path.display().to_string(),
        "--domain",
        "llm-test",
    ])?;
    assert!(ok, "schedule plan failed: {err}");
    let plan: serde_json::Value = serde_json::from_str(&plan_out)?;
    assert_eq!(plan["adaptive_rto_ms"], 86_250);
    assert_eq!(plan["waves"][0]["execution_mode"], "inline");
    assert_eq!(plan["waves"][1]["execution_mode"], "fan_out_pods");
    assert_eq!(plan["waves"][1]["adaptive_timeout_secs"], 87);

    // 5. `barrier create|settle|status` over live CLI enforces EXACTLY-ONCE & IETF Draft 08 idempotency!
    let (ok, b_create, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "run-v050",
        "barrier",
        "create",
        "--repo",
        &repo_s,
        "--barrier-id",
        "bar-w1",
        "--wave",
        "1",
        "--tasks",
        "stage-w1-a,stage-w1-b",
        "--domain",
        "llm-test",
    ])?;
    assert!(ok, "barrier create failed: {err}");
    let bc: serde_json::Value = serde_json::from_str(&b_create)?;
    assert_eq!(bc["barrier"]["expected_count"], 2);
    assert_eq!(bc["barrier"]["status"], "open");

    // First task settles -> not fired yet.
    let (ok, s_a1, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "barrier",
        "settle",
        "--task-id",
        "stage-w1-a",
        "--idempotency-key",
        "idem-a",
        "--passed",
        "true",
    ])?;
    assert!(ok, "barrier settle a1 failed: {err}");
    let sa1: serde_json::Value = serde_json::from_str(&s_a1)?;
    assert_eq!(sa1["barrier_fired"], false);
    assert_eq!(sa1["settled_count"], 1);

    // Identical replay is cleanly deduplicated.
    let (ok, s_a2, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "barrier",
        "settle",
        "--task-id",
        "stage-w1-a",
        "--idempotency-key",
        "idem-a",
        "--passed",
        "true",
    ])?;
    assert!(ok, "barrier settle replay failed: {err}");
    let sa2: serde_json::Value = serde_json::from_str(&s_a2)?;
    assert_eq!(sa2["deduplicated"], true);
    assert_eq!(sa2["barrier_fired"], false);

    // Conflicting payload under same idempotency_key is rejected!
    let (ok_conflict, _, _) = run_orca(&[
        "--ledger",
        &ledger_s,
        "barrier",
        "settle",
        "--task-id",
        "stage-w1-a",
        "--idempotency-key",
        "idem-a",
        "--passed",
        "false",
    ])?;
    assert!(!ok_conflict, "conflicting idempotency payload must fail");

    // Second task settles -> barrier fires EXACTLY ONCE!
    let (ok, s_b, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "barrier",
        "settle",
        "--task-id",
        "stage-w1-b",
        "--idempotency-key",
        "idem-b",
        "--passed",
        "true",
    ])?;
    assert!(ok, "barrier settle b failed: {err}");
    let sb: serde_json::Value = serde_json::from_str(&s_b)?;
    assert_eq!(sb["barrier_fired"], true);
    assert_eq!(sb["barrier_status"], "fired");
    assert_eq!(sb["settled_count"], 2);

    // Verify barrier status & full SHA-256 ledger hash chain!
    let (ok, st_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "barrier",
        "status",
        "--barrier-id",
        "bar-w1",
    ])?;
    assert!(ok, "barrier status failed: {err}");
    let st: serde_json::Value = serde_json::from_str(&st_out)?;
    assert_eq!(st["status"], "fired");

    let (ok, ver_out, err) = run_orca(&["--ledger", &ledger_s, "verify-ledger"])?;
    assert!(ok, "verify-ledger failed: {err}");
    let ver: serde_json::Value = serde_json::from_str(&ver_out)?;
    assert_eq!(ver["hash_chain_valid"], true);

    Ok(())
}
