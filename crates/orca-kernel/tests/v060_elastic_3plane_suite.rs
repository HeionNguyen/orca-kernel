use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_engine::KernelEngine;
use orca_kernel::OtelTraceWriter;
use orca_types::{
    AssumeGuarantee, AssuranceTier, BarrierPolicy, ContractIR, FaultClass, FrameSpec,
    ObligationIR, OracleSpec, OrcaResult, OtelSpan, StageContract, now_epoch_ms,
};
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

fn scaffold_three_crate_workspace(repo: &Path) -> OrcaResult<String> {
    fs::create_dir_all(repo.join("crates/demo-proto/src"))?;
    fs::create_dir_all(repo.join("crates/demo-engine/src/rt"))?;
    fs::create_dir_all(repo.join("crates/demo-ui/src"))?;
    fs::create_dir_all(repo.join(".orca"))?;

    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/demo-proto\", \"crates/demo-engine\", \"crates/demo-ui\"]\n",
    )?;
    fs::write(
        repo.join("crates/demo-proto/Cargo.toml"),
        "[package]\nname = \"demo-proto\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/demo-proto/src/lib.rs"),
        "pub struct SharedEvent { pub id: u64 }\npub fn version() -> u32 { 1 }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/Cargo.toml"),
        "[package]\nname = \"demo-engine\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/src/lib.rs"),
        "pub mod rt;\npub fn process(ev: &demo_proto::SharedEvent) -> u64 { ev.id }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/src/rt/mod.rs"),
        "pub fn tick() -> u64 { 0 }\n",
    )?;
    fs::write(
        repo.join("crates/demo-ui/Cargo.toml"),
        "[package]\nname = \"demo-ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-ui/src/lib.rs"),
        "pub fn render(ev: &demo_proto::SharedEvent) -> String { format!(\"{}\", ev.id) }\n",
    )?;

    fs::write(
        repo.join(".orca/policy.toml"),
        r#"
schema_version = 2
project_name = "demo-3plane"

[topology]
default_tier = "backend"
default_owner = "backend"
held_out_prefixes = ["held_out_tests", "private_oracles"]

[[topology.rules]]
crate_patterns = ["*-proto"]
path_patterns = ["crates/*-proto/**"]
tier_tag = "shared"
owner_role = "core"

[[topology.rules]]
crate_patterns = ["*-ui"]
path_patterns = ["crates/*-ui/**"]
tier_tag = "ui"
owner_role = "frontend"

[radar]
critical_rt_paths = ["**/src/rt/**"]
"#,
    )?;

    run_git(repo, &["init", "-q"])?;
    run_git(repo, &["config", "user.email", "dev@orca.local"])?;
    run_git(repo, &["config", "user.name", "Orca Dev"])?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-q", "-m", "base"])?;
    run_git(repo, &["rev-parse", "HEAD"])
}

#[test]
fn v060_gate_1_plane3_dispatch_spec_attenuates_cap_token_and_exports_wave_bundle() -> OrcaResult<()>
{
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("ws");
    let base_sha = scaffold_three_crate_workspace(&repo)?;
    let repo_s = repo.display().to_string();
    let ledger = tmp.path().join("kernel.sqlite");
    let ledger_s = ledger.display().to_string();
    let db = tmp.path().join("base.facts.db");
    let db_s = db.display().to_string();
    let contract_path = tmp.path().join("contract.ir.json");
    let contract_s = contract_path.display().to_string();

    let (ok, _, err) = run_orca(&["index", "--repo", &repo_s, "--db", &db_s])?;
    assert!(ok, "index failed: {err}");

    let (ok, _, err) = run_orca(&[
        "compile-contract",
        "--repo",
        &repo_s,
        "--slice-id",
        "slice-3plane",
        "--base-sha",
        &base_sha,
        "--targets",
        "demo-proto,demo-engine,demo-ui",
        "--goal",
        "Extend SharedEvent across engine and ui",
        "--out",
        &contract_s,
    ])?;
    assert!(ok, "compile-contract failed: {err}");

    // Dispatch entire parallel wave 1 (`demo-engine` + `demo-ui`) into out_dir!
    let dispatch_dir = tmp.path().join("dispatch-w1");
    let (ok, out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "run-v060-dispatch",
        "dispatch-spec",
        "--repo",
        &repo_s,
        "--db",
        &db_s,
        "--contract",
        &contract_s,
        "--wave",
        "1",
        "--domain",
        "llm-v060",
        "--out-dir",
        &dispatch_dir.display().to_string(),
    ])?;
    assert!(ok, "dispatch-spec --wave 1 failed: {err}");
    let summary: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(summary["wave_index"], 1);
    assert_eq!(summary["pod_count"], 2);
    assert_eq!(summary["execution_mode"], "fan_out_pods");

    let bundle_raw = fs::read_to_string(dispatch_dir.join("wave-1.bundle.json"))?;
    let bundle: serde_json::Value = serde_json::from_str(&bundle_raw)?;
    let pods = bundle["pods"]
        .as_array()
        .ok_or_else(|| orca_types::OrcaError::Validation("expected pods array".into()))?;
    assert_eq!(pods.len(), 2);

    for pod in pods {
        // Strictly attenuated child CapToken (`Cap_pod ⊑ Cap_domain`):
        let cap = &pod["attenuated_cap_token"];
        assert!(
            cap["parent_token_hash"].is_string(),
            "pod CapToken must carry cryptographic parent_token_hash"
        );
        let tools = cap["allowed_tools"]
            .as_array()
            .ok_or_else(|| orca_types::OrcaError::Validation("expected allowed_tools".into()))?;
        assert!(tools.iter().any(|t| t == "edit_in_frame"));
        assert!(
            !tools.iter().any(|t| t == "admit"),
            "Plane-3 worker pod MUST NEVER hold Admit"
        );
        let denied = cap["denied_read_prefixes"]
            .as_array()
            .ok_or_else(|| orca_types::OrcaError::Validation("expected denied_read_prefixes".into()))?;
        assert!(denied.iter().any(|d| d == "held_out_tests"));
        assert!(
            denied.iter().any(|d| d == "private_oracles"),
            "policy held_out_prefixes must propagate into attenuated pod CapToken"
        );
        let md = pod["pod_prompt_markdown"].as_str().unwrap_or("");
        assert!(md.contains("stage bind"));
        assert!(md.contains("verify-worktree"));
        assert!(md.contains("stage unbind"));
        assert!(!md.contains("slot provision"));
        assert!(!md.contains("mint-receipt"));
        assert!(!md.contains("barrier settle"));
    }

    Ok(())
}

#[test]
fn v060_gate_2_shift_left_rfc_seam_check_and_risk_weighted_audit_plan() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("ws");
    let base_sha = scaffold_three_crate_workspace(&repo)?;
    let repo_s = repo.display().to_string();
    let ledger = tmp.path().join("kernel.sqlite");
    let ledger_s = ledger.display().to_string();
    let db = tmp.path().join("base.facts.db");
    let db_s = db.display().to_string();

    let (ok, _, err) = run_orca(&["index", "--repo", &repo_s, "--db", &db_s])?;
    assert!(ok, "index failed: {err}");

    // Part A1: Clean, well-ordered RFC contract passes Shift-Left Seam Check (`seam_ready = true`).
    let good_contract = ContractIR::new(
        "rfc-good".into(),
        1,
        base_sha.clone(),
        vec![
            StageContract {
                stage_id: "stage-proto".into(),
                wave_index: 0,
                crate_name: "demo-proto".into(),
                objective: "Extend SharedEvent DTO".into(),
                frame: FrameSpec::new(
                    vec!["Cargo.toml".into(), "crates/demo-proto".into()],
                    vec!["crates/demo-proto".into()],
                    vec!["Cargo.lock".into()],
                    vec!["held_out_tests".into(), "private_oracles".into()],
                )?,
                assume_guarantee: AssumeGuarantee {
                    assumes: vec!["clean base".into()],
                    guarantees: vec!["SharedEvent remains backward-compatible".into()],
                },
                obligations: vec![ObligationIR {
                    obligation_id: "obl-proto".into(),
                    description: "proto tests pass".into(),
                    oracle_id: "orc-proto".into(),
                    required: true,
                }],
                oracles: vec![OracleSpec {
                    oracle_id: "orc-proto".into(),
                    command: vec!["cargo".into(), "test".into(), "-p".into(), "demo-proto".into()],
                    timeout_secs: 60,
                    is_held_out: false,
                }],
                tier: AssuranceTier::Tier2Standard,
            },
            StageContract {
                stage_id: "stage-ui".into(),
                wave_index: 1,
                crate_name: "demo-ui".into(),
                objective: "Render SharedEvent".into(),
                frame: FrameSpec::new(
                    vec!["crates/demo-proto".into(), "crates/demo-ui".into()],
                    vec!["crates/demo-ui".into()],
                    vec!["Cargo.lock".into()],
                    vec!["held_out_tests".into(), "private_oracles".into()],
                )?,
                assume_guarantee: AssumeGuarantee {
                    assumes: vec!["demo-proto wave 0 settled".into()],
                    guarantees: vec!["render compiles cleanly".into()],
                },
                obligations: vec![ObligationIR {
                    obligation_id: "obl-ui".into(),
                    description: "ui tests pass".into(),
                    oracle_id: "orc-ui".into(),
                    required: true,
                }],
                oracles: vec![OracleSpec {
                    oracle_id: "orc-ui".into(),
                    command: vec!["cargo".into(), "test".into(), "-p".into(), "demo-ui".into()],
                    timeout_secs: 60,
                    is_held_out: false,
                }],
                tier: AssuranceTier::Tier1Fast,
            },
        ],
    )?;
    let good_path = tmp.path().join("good.contract.json");
    fs::write(&good_path, serde_json::to_vec_pretty(&good_contract)?)?;

    let rfc_out_dir = tmp.path().join("rfc-good-out");
    let (ok, out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "audit-plan",
        "--repo",
        &repo_s,
        "--db",
        &db_s,
        "--rfc-contract",
        &good_path.display().to_string(),
        "--out-dir",
        &rfc_out_dir.display().to_string(),
    ])?;
    assert!(ok, "Shift-Left RFC check on valid contract failed: {err}");
    let rfc_good: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(rfc_good["seam_ready"], true);
    assert_eq!(rfc_good["blocking_findings"], 0);
    assert!(rfc_good["cross_tier_edges"].as_u64().unwrap_or(0) >= 1);
    assert!(rfc_out_dir.join("rfc-seam-report.md").is_file());

    // Part A2: Broken RFC contract (same-wave upstream dependency + blind read_footprint + missing guarantee)
    // is caught immediately at Minute 2 (`seam_ready = false`, non-zero exit)!
    let bad_contract = ContractIR::new(
        "rfc-bad".into(),
        1,
        base_sha.clone(),
        vec![
            StageContract {
                stage_id: "stage-proto".into(),
                wave_index: 0,
                crate_name: "demo-proto".into(),
                objective: "Edit proto".into(),
                frame: FrameSpec::new(
                    vec!["crates/demo-proto".into()],
                    vec!["crates/demo-proto".into()],
                    vec![],
                    vec!["held_out_tests".into()],
                )?,
                assume_guarantee: AssumeGuarantee {
                    assumes: vec![],
                    guarantees: vec!["   ".into()],
                },
                obligations: vec![ObligationIR {
                    obligation_id: "obl-p".into(),
                    description: "test".into(),
                    oracle_id: "orc-p".into(),
                    required: true,
                }],
                oracles: vec![OracleSpec {
                    oracle_id: "orc-p".into(),
                    command: vec!["cargo".into(), "test".into()],
                    timeout_secs: 60,
                    is_held_out: false,
                }],
                tier: AssuranceTier::Tier1Fast,
            },
            StageContract {
                stage_id: "stage-ui".into(),
                wave_index: 0, // BUG: same wave as modified upstream demo-proto!
                crate_name: "demo-ui".into(),
                objective: "Edit ui".into(),
                frame: FrameSpec::new(
                    vec!["crates/demo-ui".into()], // BUG: omits crates/demo-proto from read_footprint!
                    vec!["crates/demo-ui".into()],
                    vec![],
                    vec!["held_out_tests".into()],
                )?,
                assume_guarantee: AssumeGuarantee {
                    assumes: vec![],
                    guarantees: vec!["ok".into()],
                },
                obligations: vec![ObligationIR {
                    obligation_id: "obl-u".into(),
                    description: "test".into(),
                    oracle_id: "orc-u".into(),
                    required: true,
                }],
                oracles: vec![OracleSpec {
                    oracle_id: "orc-u".into(),
                    command: vec!["cargo".into(), "test".into()],
                    timeout_secs: 60,
                    is_held_out: false,
                }],
                tier: AssuranceTier::Tier1Fast,
            },
        ],
    )?;
    let bad_path = tmp.path().join("bad.contract.json");
    fs::write(&bad_path, serde_json::to_vec_pretty(&bad_contract)?)?;

    let (ok_bad, bad_out, _) = run_orca(&[
        "--ledger",
        &ledger_s,
        "audit-plan",
        "--repo",
        &repo_s,
        "--rfc-contract",
        &bad_path.display().to_string(),
    ])?;
    assert!(!ok_bad, "Shift-Left RFC check must reject broken wave/seam contract");
    let rfc_bad: serde_json::Value = serde_json::from_str(&bad_out)?;
    assert_eq!(rfc_bad["seam_ready"], false);
    let codes: Vec<&str> = rfc_bad["findings"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f["code"].as_str())
                .collect()
        })
        .unwrap_or_default();
    assert!(codes.contains(&"RFC-SEAM-WAVE-ORDER"), "got codes: {codes:?}");
    assert!(codes.contains(&"RFC-SEAM-READ-BLIND"), "got codes: {codes:?}");
    assert!(codes.contains(&"RFC-SEAM-MISSING-GUARANTEE"), "got codes: {codes:?}");
    assert!(codes.contains(&"RFC-SEAM-HELD-OUT-UNDECLARED"), "got codes: {codes:?}");

    // Part B: Risk-Weighted Diff Audit Plan mode partitions shards into token-budgeted batches prioritized by risk!
    fs::write(
        repo.join("crates/demo-engine/src/rt/mod.rs"),
        "pub fn tick(ptr: *mut u8) -> u64 { unsafe { std::ptr::write_bytes(ptr, 0, 1); } 1 }\n",
    )?;
    fs::write(
        repo.join("crates/demo-ui/src/lib.rs"),
        "pub fn render(ev: &demo_proto::SharedEvent) -> String { format!(\"ev:{}\", ev.id) }\n",
    )?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "rt unsafe + ui update"])?;
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    let plan_dir = tmp.path().join("audit-plan-out");
    let (ok, diff_plan_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "audit-plan",
        "--repo",
        &repo_s,
        "--base",
        &base_sha,
        "--head",
        &head_sha,
        "--domain",
        "llm-v060",
        "--out-dir",
        &plan_dir.display().to_string(),
    ])?;
    assert!(ok, "audit-plan diff mode failed: {err}");
    let diff_plan: serde_json::Value = serde_json::from_str(&diff_plan_out)?;
    assert_eq!(diff_plan["plan"]["high_risk_shards"], 1);
    assert!(plan_dir.join("audit-plan.json").is_file());
    assert!(plan_dir.join("summary.json").is_file());
    let first_batch = &diff_plan["plan"]["batches"][0];
    assert_eq!(first_batch["max_risk_tier"], "high");

    Ok(())
}

#[test]
fn v060_gate_3_active_sre_calibrate_closes_feedback_loop_from_otel_to_ledger() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let ledger = tmp.path().join("kernel.sqlite");
    let trace = tmp.path().join("otel.jsonl");
    let ledger_s = ledger.display().to_string();
    let trace_s = trace.display().to_string();
    let repo_s = repo.display().to_string();

    // Seed durable ledger with a run, a task, and a TransientQuota (429) fault event.
    let engine = KernelEngine::open(&ledger)?;
    engine.create_run("run-sre", "hash-sre")?;
    engine.ensure_capacity_domain("llm-sre", 8)?;
    engine.open_wave_barrier("bar-sre", "run-sre", 0, 1, BarrierPolicy::AllMustPass)?;
    engine.enqueue_task("t-sre", "run-sre", "bar-sre", "llm-sre", 10, 3)?;
    let _ = engine.dispatch_next_ready("llm-sre", 1_000)?;
    let _ = engine.record_fault("t-sre", FaultClass::TransientQuota, "HTTP 429", 2_000, 5_000)?;

    // Seed otel.jsonl with realistic span durations (10s, 20s, 30s, 45s) + raw fallback span.
    let writer = OtelTraceWriter::new(&trace)?;
    let base_ts = now_epoch_ms().saturating_sub(100_000);
    for (idx, dur_ms) in [10_000i64, 20_000, 30_000, 45_000].into_iter().enumerate() {
        let mut attrs = BTreeMap::new();
        attrs.insert("gen_ai.operation.name".into(), "execute_tool".into());
        attrs.insert("gen_ai.tool.name".into(), "lens".into());
        attrs.insert("orca.tool.channel".into(), "standard_mcp".into());
        writer.record_span(&OtelSpan {
            trace_id: "trace-sre".into(),
            span_id: format!("sp-{idx}"),
            parent_span_id: None,
            name: "gen_ai.tool.lens".into(),
            run_id: "run-sre".into(),
            task_id: Some("t-sre".into()),
            role: Some("backend".into()),
            start_time_ms: base_ts,
            end_time_ms: base_ts + dur_ms,
            status_ok: true,
            error_message: None,
            attributes: attrs,
        })?;
    }
    writer.record_raw_fallback_span("run-sre", "t-sre", "backend", "read_file")?;

    // 1. Dry-run `calibrate` (without --apply): reports Degraded SLO, P95 latency, Quota429 signal, does NOT mutate ledger.
    let (ok, dry_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "run-sre",
        "--trace",
        &trace_s,
        "calibrate",
        "--repo",
        &repo_s,
        "--domain",
        "llm-sre",
    ])?;
    assert!(ok, "calibrate dry-run failed: {err}");
    let dry: serde_json::Value = serde_json::from_str(&dry_out)?;
    assert_eq!(dry["slo_status"], "degraded");
    assert_eq!(dry["recommended_signal"], "quota429");
    assert_eq!(dry["applied_to_ledger"], false);
    assert_eq!(dry["quota_429_events"], 1);
    assert!(dry["p95_span_ms"].as_u64().unwrap_or(0) >= 30_000);

    // 2. Closed-loop `calibrate --apply --out`: persists calibrated AIMD decrease & RFC 6298 RTO directly into kernel.sqlite!
    let cal_file = tmp.path().join("calibration.json");
    let (ok, apply_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "--run-id",
        "run-sre",
        "--trace",
        &trace_s,
        "calibrate",
        "--repo",
        &repo_s,
        "--domain",
        "llm-sre",
        "--apply",
        "--out",
        &cal_file.display().to_string(),
    ])?;
    assert!(ok, "calibrate --apply failed: {err}");
    let applied: serde_json::Value = serde_json::from_str(&apply_out)?;
    assert_eq!(applied["applied_to_ledger"], true);
    assert!(cal_file.is_file());
    // Prior domain cap was 4 (halved from 8 by TransientQuota fault); applying Quota429 halves again to 2!
    assert_eq!(applied["resulting_aimd_cap"], 2);

    // 3. Verify scheduler state persisted in kernel.sqlite & SHA-256 event hash chain stays 100% intact!
    let (ok, st_out, err) = run_orca(&[
        "--ledger",
        &ledger_s,
        "schedule",
        "status",
        "--repo",
        &repo_s,
        "--domain",
        "llm-sre",
    ])?;
    assert!(ok, "schedule status after calibrate failed: {err}");
    let st: serde_json::Value = serde_json::from_str(&st_out)?;
    assert_eq!(st["capacity"]["current_cap"], 2);
    assert_eq!(st["rto"]["sample_count"], 1);

    let (ok, ver_out, err) = run_orca(&["--ledger", &ledger_s, "verify-ledger"])?;
    assert!(ok, "verify-ledger failed: {err}");
    let ver: serde_json::Value = serde_json::from_str(&ver_out)?;
    assert_eq!(ver["hash_chain_valid"], true);

    Ok(())
}
