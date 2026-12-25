use std::fs;
use std::path::Path;
use std::process::Command;

use orca_engine::{KernelEngine, hardware_parallelism};
use orca_intel::extract_rust_workspace_facts;
use orca_types::{BudgetPolicy, DEFAULT_REPO_SPEC_IR_TOML, FeedbackSignal, OrcaError, OrcaResult, now_epoch_ms};
use tempfile::TempDir;

fn orca_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn run_git(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new("git").arg("-C").arg(repo).args(args).output()?;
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

fn create_phase3_repo(repo: &Path) -> OrcaResult<String> {
    fs::create_dir_all(repo.join("crates/demo-proto/src"))?;
    fs::create_dir_all(repo.join("crates/demo-engine/src"))?;
    fs::create_dir_all(repo.join("docs"))?;
    fs::create_dir_all(repo.join("scripts"))?;

    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/demo-proto\", \"crates/demo-engine\"]\n",
    )?;
    fs::write(
        repo.join("crates/demo-proto/Cargo.toml"),
        "[package]\nname = \"demo-proto\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        repo.join("crates/demo-proto/src/lib.rs"),
        "pub struct Msg { pub id: u64 }\npub fn tag(m: &Msg) -> u64 { m.id }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/Cargo.toml"),
        "[package]\nname = \"demo-engine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/src/lib.rs"),
        "pub fn handle(m: &demo_proto::Msg) -> u64 { demo_proto::tag(m) }\n",
    )?;
    fs::write(
        repo.join("AGENTS.md"),
        "# Constitution\n\n## 1. Boundaries\nProto is shared.\n\n## 2. Verification\nRun repo gate.\n",
    )?;
    fs::write(
        repo.join("README.md"),
        "# Demo Workspace\n\n## Overview\nSecondary readme.\n",
    )?;
    fs::write(
        repo.join("docs/02-ARCHITECTURE.md"),
        "# Architecture\n\n## 1. Graph\nDAG notes.\n\n## 2. Concurrency\nLock-free.\n",
    )?;
    fs::write(repo.join("scripts/repo-gate.sh"), "#!/usr/bin/env sh\nexit 0\n")?;

    run_git(repo, &["init", "-b", "main"])?;
    run_git(repo, &["config", "user.email", "p3@example.com"])?;
    run_git(repo, &["config", "user.name", "Phase3 Bot"])?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init"])?;
    run_git(repo, &["rev-parse", "HEAD"])
}

#[test]
fn phase3_policy_facts_classifies_primary_vs_reference_docs_with_line_numbered_headings()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let _ = create_phase3_repo(&repo)?;

    let facts = extract_rust_workspace_facts(&repo)?;
    let agents = facts
        .normative_docs
        .iter()
        .find(|d| d.rel_path == "AGENTS.md")
        .ok_or_else(|| OrcaError::NotFound("AGENTS.md missing".into()))?;
    assert_eq!(agents.kind, "primary_normative");
    assert_eq!(
        agents.headings,
        vec![
            "L1: # Constitution",
            "L3: ## 1. Boundaries",
            "L6: ## 2. Verification",
        ]
    );

    let readme = facts
        .normative_docs
        .iter()
        .find(|d| d.rel_path == "README.md")
        .ok_or_else(|| OrcaError::NotFound("README.md missing".into()))?;
    assert_eq!(readme.kind, "reference_doc");
    assert_eq!(readme.headings, vec!["L1: # Demo Workspace", "L3: ## Overview"]);

    let arch = facts
        .normative_docs
        .iter()
        .find(|d| d.rel_path == "docs/02-ARCHITECTURE.md")
        .ok_or_else(|| OrcaError::NotFound("docs/02-ARCHITECTURE.md missing".into()))?;
    assert_eq!(arch.kind, "reference_doc");
    assert_eq!(
        arch.headings,
        vec![
            "L1: # Architecture",
            "L3: ## 1. Graph",
            "L6: ## 2. Concurrency",
        ]
    );

    let gate = facts
        .normative_docs
        .iter()
        .find(|d| d.rel_path == "scripts/repo-gate.sh")
        .ok_or_else(|| OrcaError::NotFound("scripts/repo-gate.sh missing".into()))?;
    assert_eq!(gate.kind, "gate_script");
    assert!(gate.headings.is_empty());

    Ok(())
}

#[test]
fn phase3_aimd_initializes_with_rfc5681_slow_start_and_grows_on_clean_waves() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let engine = KernelEngine::open(tmp.path().join("kernel.sqlite"))?;
    let budgets = BudgetPolicy::default();
    let expected_max = hardware_parallelism().max(2);

    // 1. Fresh capacity domain starts at RFC 5681 Slow Start IW=2 (NOT max_cap!).
    let s0 = engine.get_scheduler_domain_state("llm-slow-start", &budgets)?;
    assert_eq!(s0.capacity.max_cap, expected_max);
    assert_eq!(s0.capacity.current_cap, 2u32.min(expected_max));

    // 2. Clean wave grows current_cap additively (+1 up to max_cap).
    let s1 = engine.record_scheduler_feedback(
        "run-ss",
        "llm-slow-start",
        FeedbackSignal::CleanWave,
        Some(15_000),
        &budgets,
        now_epoch_ms(),
    )?;
    assert_eq!(s1.capacity.current_cap, 3u32.min(expected_max));

    // 3. Quota429 halves current_cap immediately with backoff cooldown.
    let s2 = engine.record_scheduler_feedback(
        "run-ss",
        "llm-slow-start",
        FeedbackSignal::Quota429,
        Some(30_000),
        &budgets,
        now_epoch_ms(),
    )?;
    assert_eq!(s2.capacity.current_cap, (s1.capacity.current_cap / 2).max(1));
    assert!(s2.capacity.cooldown_until_ms > 0);
    Ok(())
}

#[test]
fn phase3_mealy_policy_syncing_splits_compile_and_forces_ops_handoff() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kh");
    let repo = tmp.path().join("repo");
    let _ = create_phase3_repo(&repo)?;
    let ledger = repo.join(".orca/state/kernel.sqlite");

    // 1. `run start` -> PolicySyncing (!ready_for_gate): must stop at `policy compile` + `run next`,
    //    NEVER bundling `publish-gate` or `policy lock` into `@core`/`@lead`'s step!
    let (ok, out, err) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-sod-handoff",
            "run",
            "start",
            "--repo",
            &repo.to_string_lossy(),
            "--intent",
            "Verify SoD handoff",
        ],
    )?;
    assert!(ok, "run start failed: {err}");
    let d1: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(d1["current_state"], "policy_syncing");
    assert_eq!(d1["target_role"], "core");
    let cmds1: Vec<&str> = d1["suggested_commands"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(cmds1.iter().any(|c| c.contains("policy compile")));
    assert!(cmds1.iter().any(|c| c.contains("run next")));
    assert!(
        !cmds1.iter().any(|c| c.contains("publish-gate")),
        "pre-compile PolicySyncing directive MUST NOT include publish-gate (belongs to @ops)"
    );
    assert!(
        !cmds1.iter().any(|c| c.contains("policy lock")),
        "pre-compile PolicySyncing directive MUST NOT include policy lock (belongs to @ops)"
    );

    // 2. Write valid spec.ir.toml & compile deterministically -> `run next` MUST hand off to `@ops`!
    fs::write(
        repo.join(DEFAULT_REPO_SPEC_IR_TOML),
        r#"schema_version = 1

[meta]
project_name = "demo-p3"
ecosystem = "rust"
raw_sources = ["AGENTS.md", "scripts/repo-gate.sh"]

[[tiers]]
id = "shared"
owner_role = "core"
crates = ["demo-proto"]
paths = ["Cargo.toml", "AGENTS.md"]
allowed_internal_tiers = ["shared"]
forbidden_internal_tiers = ["backend"]
provenance = "AGENTS.md#section-1"

[[tiers]]
id = "backend"
owner_role = "backend"
crates = ["demo-engine"]
allowed_internal_tiers = ["shared", "backend"]
provenance = "AGENTS.md#section-1"

[[verification_gates]]
id = "repo-gate"
command = ["sh", "scripts/repo-gate.sh"]
scope = "stage"
timeout_secs = 60
provenance = "scripts/repo-gate.sh"
"#,
    )?;
    let (ok, _, err) = run_orca(
        &kernel_home,
        &["policy", "compile", "--repo", &repo.to_string_lossy()],
    )?;
    assert!(ok, "policy compile failed: {err}");

    let (ok, out_next, err_next) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger.to_string_lossy(),
            "--run-id",
            "run-sod-handoff",
            "run",
            "next",
            "--repo",
            &repo.to_string_lossy(),
        ],
    )?;
    assert!(ok, "run next failed: {err_next}");
    let d2: serde_json::Value = serde_json::from_str(&out_next)?;
    assert_eq!(d2["current_state"], "policy_syncing");
    assert_eq!(d2["target_role"], "ops");
    let cmds2: Vec<&str> = d2["suggested_commands"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(cmds2.iter().any(|c| c.contains("publish-gate")));
    assert!(cmds2.iter().any(|c| c.contains("policy lock")));

    Ok(())
}

#[test]
fn phase3_dispatch_spec_and_capsule_emit_mcp_lens_and_stage_bind_with_zero_v070_legacy()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kh");
    let repo = tmp.path().join("repo");
    let base_sha = create_phase3_repo(&repo)?;
    let repo_s = repo.to_string_lossy().to_string();
    let ledger_s = repo.join(".orca/state/kernel.sqlite").to_string_lossy().to_string();
    let db_s = repo.join(".orca/state/base.facts.db").to_string_lossy().to_string();
    let contract_s = repo.join(".orca/state/contract.ir.json").to_string_lossy().to_string();
    let out_dir = tmp.path().join("dispatch");

    let (ok, _, err) = run_orca(&kernel_home, &["index", "--repo", &repo_s, "--db", &db_s])?;
    assert!(ok, "index failed: {err}");

    let (ok, _, err) = run_orca(
        &kernel_home,
        &[
            "compile-contract",
            "--repo",
            &repo_s,
            "--slice-id",
            "slice-p3",
            "--base-sha",
            &base_sha,
            "--targets",
            "demo-proto,demo-engine",
            "--goal",
            "Verify v0.10.0 dispatch",
            "--out",
            &contract_s,
        ],
    )?;
    assert!(ok, "compile-contract failed: {err}");

    let (ok, _, err) = run_orca(
        &kernel_home,
        &[
            "--ledger",
            &ledger_s,
            "--run-id",
            "run-p3-dispatch",
            "dispatch-spec",
            "--repo",
            &repo_s,
            "--db",
            &db_s,
            "--contract",
            &contract_s,
            "--wave",
            "1",
            "--out-dir",
            &out_dir.to_string_lossy(),
        ],
    )?;
    assert!(ok, "dispatch-spec failed: {err}");

    let bundle_raw = fs::read_to_string(out_dir.join("wave-1.bundle.json"))?;
    let bundle: serde_json::Value = serde_json::from_str(&bundle_raw)?;
    let pod = &bundle["pods"][0];
    let md = pod["pod_prompt_markdown"].as_str().unwrap_or("");

    // Clean v0.10.0 lifecycle commands & MCP-first Pull Handles:
    assert!(pod["commands"]["stage_bind"].as_str().is_some_and(|s| s.contains("stage bind")));
    assert!(pod["commands"]["verify_worktree"].as_str().is_some_and(|s| s.contains("verify-worktree")));
    assert!(pod["commands"]["stage_unbind"].as_str().is_some_and(|s| s.contains("stage unbind")));
    assert!(md.contains("stage bind"));
    assert!(md.contains("verify-worktree"));
    assert!(md.contains("stage unbind"));
    assert!(md.contains("edit_in_frame"));
    assert!(md.contains("Host MCP `lens`"));

    // Zero obsolete v0.7.0 commands:
    assert!(!md.contains("slot provision"));
    assert!(!md.contains("mint-receipt"));
    assert!(!md.contains("barrier settle"));

    Ok(())
}
