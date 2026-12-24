use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use orca_contract::{compile_contract_from_dag, project_push_capsule};
use orca_engine::KernelEngine;
use orca_intel::{StackedFactStore, WorkspaceDag};
use orca_kernel::{
    OcapMcpHandler, OcapSocketServer, OtelTraceWriter, compute_scorecard, connect_ocap_client,
    validate_bot_packs,
};
use orca_substrate::{
    SandboxMode, SlotManager, TreeSnapshot, commit_wave_transactional, extract_scoped_patch,
};
use orca_types::{
    AuditFileDiff, BarrierPolicy, BudgetPolicy, CapToken, DEFAULT_HELD_OUT_PREFIX, FaultClass,
    MAX_AUDIT_SHARD_DIFF_LINES, MAX_AUDIT_SHARD_RENDERED_LINES, MAX_PUSH_CAPSULE_LINES,
    OracleEvidence, OrcaError, OrcaResult, PackAxiomPolicy, RadarPolicy, RoleKind, ShardVerdict,
    ShipVerdict, ToolName, TopologyPolicy, WorkspacePolicy, now_epoch_ms, sha256_str,
};
use orca_verify::{
    FormalTargetSpec, FormalToolKind, FormalVerificationStatus, generate_kani_harness_template,
    mint_in_toto_link, partition_directed_audit_shards, reduce_audit_verdicts,
    run_selective_tier_c, scan_workspace_paths, verify_in_toto_chain,
};
use rmcp::model::CallToolRequestParams;
use tempfile::TempDir;

fn tool_req(name: &'static str, val: serde_json::Value) -> CallToolRequestParams {
    let req = CallToolRequestParams::new(name);
    match val {
        serde_json::Value::Object(map) => req.with_arguments(map),
        _ => req,
    }
}

fn short_sock_dir() -> OrcaResult<TempDir> {
    Ok(tempfile::Builder::new().prefix("m3-").tempdir_in("/tmp")?)
}

fn create_slice11_workspace(repo: &Path) -> OrcaResult<()> {
    fs::create_dir_all(repo.join("crates/s11-protocol/src"))?;
    fs::create_dir_all(repo.join("crates/s11-engine/src/rt"))?;
    fs::create_dir_all(repo.join("crates/s11-session/src"))?;
    fs::create_dir_all(repo.join("crates/s11-mixer-ui/src"))?;
    fs::create_dir_all(repo.join("crates/s11-app/src"))?;
    fs::create_dir_all(repo.join("held_out_tests"))?;

    fs::write(
        repo.join("Cargo.toml"),
        r#"[workspace]
resolver = "3"
members = [
    "crates/s11-protocol",
    "crates/s11-engine",
    "crates/s11-session",
    "crates/s11-mixer-ui",
    "crates/s11-app",
]
"#,
    )?;
    fs::write(
        repo.join("crates/s11-protocol/Cargo.toml"),
        "[package]\nname = \"s11-protocol\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        repo.join("crates/s11-engine/Cargo.toml"),
        "[package]\nname = \"s11-engine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ns11-protocol = { path = \"../s11-protocol\" }\n",
    )?;
    fs::write(
        repo.join("crates/s11-session/Cargo.toml"),
        "[package]\nname = \"s11-session\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ns11-protocol = { path = \"../s11-protocol\" }\n",
    )?;
    fs::write(
        repo.join("crates/s11-mixer-ui/Cargo.toml"),
        "[package]\nname = \"s11-mixer-ui\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ns11-protocol = { path = \"../s11-protocol\" }\n",
    )?;
    fs::write(
        repo.join("crates/s11-app/Cargo.toml"),
        "[package]\nname = \"s11-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ns11-protocol = { path = \"../s11-protocol\" }\ns11-engine = { path = \"../s11-engine\" }\ns11-session = { path = \"../s11-session\" }\ns11-mixer-ui = { path = \"../s11-mixer-ui\" }\n",
    )?;

    fs::write(
        repo.join("crates/s11-protocol/src/lib.rs"),
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub struct StemGain(pub u32);\n",
    )?;
    fs::write(
        repo.join("crates/s11-engine/src/rt/mod.rs"),
        "use s11_protocol::StemGain;\npub fn apply_gain(sample: i32, g: StemGain) -> i32 { sample * (g.0 as i32) }\n",
    )?;
    fs::write(
        repo.join("crates/s11-engine/src/lib.rs"),
        "pub mod rt;\n",
    )?;
    fs::write(
        repo.join("crates/s11-session/src/lib.rs"),
        "use s11_protocol::StemGain;\npub fn default_stem_gain() -> StemGain { StemGain(1) }\n",
    )?;
    fs::write(
        repo.join("crates/s11-mixer-ui/src/lib.rs"),
        "use s11_protocol::StemGain;\npub fn format_gain_badge(g: StemGain) -> String { format!(\"{}x\", g.0) }\n",
    )?;
    fs::write(
        repo.join("crates/s11-app/src/main.rs"),
        "fn main() { let _ = s11_session::default_stem_gain(); }\n",
    )?;
    fs::write(
        repo.join("held_out_tests/slice11_oracle.rs"),
        "// Evaluator-only held-out oracle\npub const HELD_OUT_SECRET: &str = \"S11_OK\";\n",
    )?;
    Ok(())
}

#[tokio::test]
async fn m3_gate_1_full_e2e_slice11_six_block_dress_rehearsal() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let sock_dir = short_sock_dir()?;
    let repo = tmp.path().join("slice11-repo");
    let state = tmp.path().join("state");
    create_slice11_workspace(&repo)?;

    let run_id = "run-slice-11-e2e";
    let base_tree_sha = TreeSnapshot::capture(&repo)?.tree_hash();

    // 1. Block 3 (S-Glean) + Block 4 (PC-AGC): DAG load, base index, contract compilation & <=400L capsules.
    let dag = WorkspaceDag::load_from_cargo_metadata(&repo)?;
    assert_eq!(dag.nodes.len(), 5);
    assert_eq!(dag.waves.len(), 3); // Wave 0: protocol; Wave 1: engine||mixer-ui||session; Wave 2: app

    let base_store = StackedFactStore::open_base(&repo, state.join("base.facts.db"))?;
    base_store.index_workspace()?;

    let all_crates: Vec<String> = dag.nodes.iter().map(|n| n.name.clone()).collect();
    let contract = compile_contract_from_dag(
        "slice-11",
        &base_tree_sha,
        &dag,
        &all_crates,
        "Slice 11 stem routing & formal verification",
    )?;
    let contract_hash = contract.contract_hash();

    let engine = KernelEngine::open(state.join("kernel.sqlite"))?;
    let trace_path = state.join("otel.jsonl");
    let otel = OtelTraceWriter::new(&trace_path)?;
    let slot_mgr = SlotManager::new(&state)?;

    engine.create_run(run_id, &contract_hash)?;
    engine.ensure_capacity_domain("studio-pool", 4)?;

    // Project Push Capsules for ALL 5 stages -> assert <= 400L & record OTel spans.
    let budgets = BudgetPolicy::default();
    for stage in &contract.stages {
        let cap = project_push_capsule(
            &contract,
            &stage.stage_id,
            &base_store,
            Some(&dag),
            &[],
            &budgets,
            Some(MAX_PUSH_CAPSULE_LINES),
        )?;
        assert!(cap.total_lines <= MAX_PUSH_CAPSULE_LINES);
        let est_tokens = (cap.markdown.len() as u64) / 4;
        otel.record_capsule_span(
            run_id,
            &stage.stage_id,
            &stage.stage_id,
            cap.total_lines,
            cap.max_lines_budget,
            est_tokens,
            cap.token_budget,
            cap.elided_semantic_units,
        )?;
    }

    // Target edits per crate across Waves 0, 1, 2 (each strictly inside W_i, zero panics!).
    let wave_edits: Vec<(&str, &str, &str)> = vec![
        (
            "s11-protocol",
            "crates/s11-protocol/src/lib.rs",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub struct StemGain(pub u32);\nimpl StemGain { pub const fn clamped(v: u32) -> Self { Self(if v > 4 { 4 } else { v }) } }\n",
        ),
        (
            "s11-engine",
            "crates/s11-engine/src/rt/mod.rs",
            "use s11_protocol::StemGain;\npub fn apply_gain(sample: i32, g: StemGain) -> i32 { sample.saturating_mul(g.0 as i32) }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn rt_gain_scales() { assert_eq!(apply_gain(10, StemGain::clamped(2)), 20); }\n}\n",
        ),
        (
            "s11-session",
            "crates/s11-session/src/lib.rs",
            "use s11_protocol::StemGain;\npub fn default_stem_gain() -> StemGain { StemGain::clamped(2) }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn session_gain_clamped() { assert_eq!(default_stem_gain().0, 2); }\n}\n",
        ),
        (
            "s11-mixer-ui",
            "crates/s11-mixer-ui/src/lib.rs",
            "use s11_protocol::StemGain;\npub fn format_gain_badge(g: StemGain) -> String { format!(\"{}x\", g.0) }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn ui_badge_renders() { assert_eq!(format_gain_badge(StemGain::clamped(3)), \"3x\"); }\n}\n",
        ),
        (
            "s11-app",
            "crates/s11-app/src/main.rs",
            "fn main() {\n    let g = s11_session::default_stem_gain();\n    let _out = s11_engine::rt::apply_gain(4, g);\n    let _badge = s11_mixer_ui::format_gain_badge(g);\n}\n",
        ),
    ];

    let mut in_toto_chain = Vec::new();
    let mut prev_wave_tree_sha = base_tree_sha.clone();
    let mut all_audit_diffs: Vec<AuditFileDiff> = Vec::new();

    // Execute Wave 0 -> Wave 1 (3 parallel CoW workers + 429 quota chaos!) -> Wave 2!
    for wave_idx in 0..3u32 {
        let wave_stages: Vec<_> = contract
            .stages
            .iter()
            .filter(|s| s.wave_index == wave_idx)
            .cloned()
            .collect();
        assert!(!wave_stages.is_empty());

        let barrier_id = format!("bar-s11-w{wave_idx}");
        engine.open_wave_barrier(
            &barrier_id,
            run_id,
            wave_idx,
            u32::try_from(wave_stages.len()).unwrap_or(1),
            BarrierPolicy::AllMustPass,
        )?;
        for st in &wave_stages {
            engine.enqueue_task(&st.stage_id, run_id, &barrier_id, "studio-pool", 10, 3)?;
        }

        // Inject real HTTP 429 TransientQuota fault mid-Wave 1 on `stage.s11-session`!
        if wave_idx == 1 {
            let claimed = engine.dispatch_next_ready("studio-pool", 1000)?;
            assert!(claimed.is_some());
            if let Some(t) = claimed {
                let f = engine.record_fault(&t.task_id, FaultClass::TransientQuota, "HTTP 429", 1050, 200)?;
                assert!(!f.coordinator_wakeup, "429 MUST NOT trigger spurious wakeup");
                assert!(!f.barrier_fired);
                assert_eq!(f.domain_current_cap, 2);
            }
        }

        let wave_fires = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();

        for (slot_i, stage) in wave_stages.iter().enumerate() {
            let Some((_, edit_rel, edit_content)) = wave_edits
                .iter()
                .find(|(k, _, _)| *k == stage.crate_name)
                .copied()
            else {
                return Err(OrcaError::NotFound(stage.crate_name.clone()));
            };

            let slot = slot_mgr.provision_slot(&format!("s11-w{wave_idx}-{slot_i}"), &repo)?;
            let sock_path = sock_dir.path().join(format!("w{wave_idx}_{slot_i}.sock"));
            let engine_c = engine.clone();
            let otel_c = otel.clone();
            let store_c = base_store.clone();
            let fires_c = Arc::clone(&wave_fires);
            let st_clone = stage.clone();

            let token = CapToken::new(
                format!("tok-w{wave_idx}-{slot_i}"),
                run_id.into(),
                stage.stage_id.clone(),
                RoleKind::Worker,
                ToolName::default_tools_for_role(RoleKind::Worker),
                stage.frame.read_footprint.clone(),
                stage.frame.write_footprint.clone(),
                vec![DEFAULT_HELD_OUT_PREFIX.into()],
                25,
                64 * 1024,
                120,
                now_epoch_ms() + 300_000,
                None,
            )?;

            handles.push(tokio::spawn(async move {
                // Claim task after Wave-1 cooldown timestamp (t=2000).
                let _claimed = engine_c.dispatch_next_ready("studio-pool", 2000)?;

                let handler = OcapMcpHandler::new(
                    token,
                    slot.clone(),
                    Some(engine_c.clone()),
                    otel_c,
                    SandboxMode::TransactionalAirlock,
                    false,
                )
                .with_fact_store(store_c);
                let server = OcapSocketServer::bind(&sock_path, handler)?;
                let client = connect_ocap_client(server.socket_path(), &st_clone.stage_id).await?;

                // 1. Worker inspects target via standard MCP `lens` (skeleton).
                let _ = client
                    .call_tool(tool_req(
                        "lens",
                        serde_json::json!({ "mode": "skeleton", "rel_path": edit_rel }),
                    ))
                    .await
                    .map_err(|e| OrcaError::Internal(e.to_string()))?;

                // 2. Worker edits strictly inside W_i via `edit_in_frame` with instant ACI syntax+radar feedback!
                let edit_res = client
                    .call_tool(tool_req(
                        "edit_in_frame",
                        serde_json::json!({ "rel_path": edit_rel, "content": edit_content }),
                    ))
                    .await
                    .map_err(|e| OrcaError::Internal(e.to_string()))?;
                let edit_dbg = format!("{:?}", edit_res.content);
                assert!(edit_dbg.contains("\\\"syntax_ok\\\":true"));
                assert!(edit_dbg.contains("\\\"radar_blocking_count\\\":0"));

                // 3. Worker emits structured `checkpoint`.
                let _ = client
                    .call_tool(tool_req(
                        "checkpoint",
                        serde_json::json!({
                            "summary": format!("completed {}", st_clone.stage_id),
                            "idempotency_key": format!("ckpt-{}", st_clone.stage_id),
                        }),
                    ))
                    .await
                    .map_err(|e| OrcaError::Internal(e.to_string()))?;

                let _ = client.cancel().await;
                server.shutdown();

                let patch = extract_scoped_patch(
                    &st_clone.stage_id,
                    &slot,
                    &st_clone.frame.write_footprint,
                )?;

                let settlement = engine_c.record_task_settlement(
                    &st_clone.stage_id,
                    &format!("idem-s11-{}", st_clone.stage_id),
                    true,
                    Some(&patch.candidate_tree_hash),
                    None,
                )?;
                if settlement.barrier_fired {
                    fires_c.fetch_add(1, Ordering::SeqCst);
                }

                Ok::<_, OrcaError>((patch, edit_rel.to_string(), st_clone.crate_name))
            }));
        }

        let mut patches = Vec::new();
        for h in handles {
            let (patch, edit_rel, krate) = h
                .await
                .map_err(|e| OrcaError::Internal(e.to_string()))??;
            let tier_tag = if krate.ends_with("-ui") {
                "ui"
            } else if krate.ends_with("-app") {
                "glue"
            } else if krate.ends_with("-protocol") {
                "shared"
            } else {
                "backend"
            };
            all_audit_diffs.push(AuditFileDiff {
                rel_path: edit_rel,
                crate_name: krate,
                tier_tag: tier_tag.into(),
                added_lines: 6,
                removed_lines: 1,
                hunks_u3: vec!["@@ -1,2 +1,6 @@\n+ // slice 11 verified update".into()],
            });
            patches.push(patch);
        }

        // EXACTLY ONE atomic barrier wakeup per wave!
        assert_eq!(wave_fires.load(Ordering::SeqCst), 1);

        // 3-phase transactional wave commit into target repo!
        let commit = commit_wave_transactional(&repo, &patches)?;
        assert_eq!(commit.previous_tree_hash, prev_wave_tree_sha);

        // Mint wave in-toto Link (`prev_wave_tree_sha -> commit.new_tree_hash`).
        let rep_stage = &wave_stages[0];
        let pass_ev = OracleEvidence {
            oracle_id: rep_stage.oracles[0].oracle_id.clone(),
            command: rep_stage.oracles[0].command.clone(),
            is_held_out: false,
            exit_code: 0,
            passed: true,
            duration_ms: 10,
            stdout_sha256: sha256_str("ok"),
            stderr_sha256: sha256_str(""),
            stdout_excerpt: "ok".into(),
            stderr_excerpt: String::new(),
        };
        let link = mint_in_toto_link(
            format!("wave-{wave_idx}"),
            run_id.into(),
            rep_stage.stage_id.clone(),
            rep_stage,
            contract_hash.clone(),
            prev_wave_tree_sha.clone(),
            commit.new_tree_hash.clone(),
            wave_idx == 0,
            &[pass_ev],
            None,
            0,
            None,
        );
        in_toto_chain.push(link);
        prev_wave_tree_sha = commit.new_tree_hash;
    }

    // 2. Verify full workspace compiles & passes unit tests after all 3 waves!
    let cargo_out = Command::new("cargo")
        .args(["test", "--workspace", "--quiet"])
        .current_dir(&repo)
        .output()?;
    assert!(
        cargo_out.status.success(),
        "Slice 11 integrated workspace tests failed: {}",
        String::from_utf8_lossy(&cargo_out.stderr)
    );

    // 3. Selective Tier C formal verification: P0 `s11-engine` vs non-P0 `s11-mixer-ui`.
    let default_radar = RadarPolicy::default();
    let eval_slot = slot_mgr.provision_slot("s11-tier-c", &repo)?;
    let p0_report = run_selective_tier_c(
        &eval_slot,
        &FormalTargetSpec {
            crate_name: "s11-engine".into(),
            crate_root_rel: "crates/s11-engine".into(),
            p0_kernel: true,
            tool: FormalToolKind::Kani,
            harness_or_test: "verify_gain_bounds".into(),
            timeout_secs: 60,
        },
        SandboxMode::TransactionalAirlock,
        true,
        &default_radar,
    )
    .await?;
    assert!(p0_report.p0_static_invariants_clean);
    assert!(matches!(
        p0_report.status,
        FormalVerificationStatus::Verified | FormalVerificationStatus::DowngradedUnavailable
    ));
    otel.record_tier_c_span(
        run_id,
        "s11-engine",
        "kani",
        match p0_report.status {
            FormalVerificationStatus::Verified => "verified",
            _ => "downgraded_unavailable",
        },
        true,
    )?;

    let ui_report = run_selective_tier_c(
        &eval_slot,
        &FormalTargetSpec {
            crate_name: "s11-mixer-ui".into(),
            crate_root_rel: "crates/s11-mixer-ui".into(),
            p0_kernel: false,
            tool: FormalToolKind::Kani,
            harness_or_test: "none".into(),
            timeout_secs: 30,
        },
        SandboxMode::TransactionalAirlock,
        true,
        &default_radar,
    )
    .await?;
    assert_eq!(ui_report.status, FormalVerificationStatus::SkippedNonP0);

    // 4. End-to-end `in-toto` chain verification (< 50 ms) + Compositional Audit + Gate Ship Approved!
    let t_chain = Instant::now();
    verify_in_toto_chain(&in_toto_chain, &base_tree_sha, &prev_wave_tree_sha)?;
    assert!(t_chain.elapsed().as_millis() < 50);

    let default_policy = WorkspacePolicy::neutral_default();
    let touched_paths: Vec<String> = all_audit_diffs.iter().map(|d| d.rel_path.clone()).collect();
    let radar_hits = scan_workspace_paths(&repo, &touched_paths, &default_policy.radar)?;
    let shards = partition_directed_audit_shards(
        &all_audit_diffs,
        Some(&contract),
        None,
        &radar_hits,
        None,
        &default_policy,
        Some(MAX_AUDIT_SHARD_DIFF_LINES),
    );
    assert!(shards.iter().all(|s| s.total_lines <= MAX_AUDIT_SHARD_RENDERED_LINES));

    let audit_report = reduce_audit_verdicts(
        run_id,
        1,
        &[ShardVerdict {
            shard_id: "audit-s1-backend".into(),
            owner_role: "backend".into(),
            findings: vec![],
        }],
        &radar_hits,
        &in_toto_chain,
        Some(&base_tree_sha),
        Some(&prev_wave_tree_sha),
        &TopologyPolicy::default(),
    );
    assert_eq!(audit_report.verdict, ShipVerdict::Approved);
    assert!(audit_report.in_toto_chain_valid);

    // 5. Final OpenTelemetry GenAI Scorecard asserts ALL M3 Exit Gate SLOs!
    let scorecard = compute_scorecard(run_id, &engine, Some(&trace_path))?;
    eprintln!("\n{}\n", scorecard.markdown_summary);

    assert!(scorecard.event_chain_valid);
    assert_eq!(scorecard.passed_tasks, 5);
    assert_eq!(scorecard.fired_barriers, 3);
    assert_eq!(scorecard.spurious_wakeups, 0);
    assert_eq!(scorecard.tool_crash_count, 0);
    assert_eq!(scorecard.usage_limit_collapses, 0);
    assert_eq!(scorecard.capsule_truncation_events, 0);
    assert_eq!(scorecard.crash_count, 0);
    assert!(
        scorecard.tool_adherence_bps >= 9500,
        "MCP tool adherence below 95% SLO: {} bps",
        scorecard.tool_adherence_bps
    );
    assert!(scorecard.quota_429_events >= 1);
    Ok(())
}

#[test]
fn m3_gate_2_exhaustive_six_bot_packs_and_cli_surface_validation() -> OrcaResult<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ws_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| OrcaError::Internal("failed to locate workspace root".into()))?;
    let packs_dir = ws_root.join("bot-packs");

    // 1. Validate directly via live compiled `orca-kernel validate-packs` CLI binary!
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_orca-kernel"));
    let out = Command::new(&bin)
        .args(["validate-packs", "--dir"])
        .arg(&packs_dir)
        .output()?;
    assert!(
        out.status.success(),
        "orca-kernel validate-packs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["total_packs"], 6);
    assert!(parsed["max_soul_lines_observed"].as_u64().unwrap_or(999) <= 40);
    assert!(parsed["max_skill_lines_observed"].as_u64().unwrap_or(999) <= 70);

    // 2. Tamper tests: nonexistent CLI command OR mismatched YAML frontmatter MUST be rejected!
    let tmp = TempDir::new()?;
    let packs_slugs = [
        ("lead", "task-and-program-orchestration"),
        ("core", "platform-contract-and-docs"),
        ("backend", "backend-domain-workflow"),
        ("frontend", "frontend-ui-workflow"),
        ("audit", "independent-topology-audit"),
        ("ops", "workspace-lifecycle-ops"),
    ];
    for (pack, slug) in packs_slugs {
        let src_skill_dir = packs_dir.join(pack).join("skills").join(slug);
        let dst_skill_dir = tmp.path().join(pack).join("skills").join(slug);
        fs::create_dir_all(&dst_skill_dir)?;
        fs::copy(
            packs_dir.join(pack).join("SOUL.md"),
            tmp.path().join(pack).join("SOUL.md"),
        )?;
        fs::copy(
            packs_dir.join(pack).join("role.json"),
            tmp.path().join(pack).join("role.json"),
        )?;
        fs::copy(src_skill_dir.join("SKILL.md"), dst_skill_dir.join("SKILL.md"))?;
        let src_refs = src_skill_dir.join("references");
        if src_refs.is_dir() {
            let dst_refs = dst_skill_dir.join("references");
            fs::create_dir_all(&dst_refs)?;
            for entry in fs::read_dir(&src_refs)? {
                let entry = entry?;
                if entry.path().is_file() {
                    fs::copy(entry.path(), dst_refs.join(entry.file_name()))?;
                }
            }
        }
    }

    let known_cmds: BTreeSet<String> = [
        "init",
        "run",
        "goal",
        "deliver",
        "gc",
        "policy",
        "dag",
        "index",
        "lens",
        "compile-contract",
        "schema",
        "validate-contract",
        "project-capsule",
        "quotient-fix",
        "radar",
        "tier-c",
        "audit-shard",
        "audit-reduce",
        "mint-receipt",
        "record-event",
        "verify-chain",
        "verify-receipt",
        "slot",
        "serve-mcp",
        "schedule",
        "barrier",
        "dispatch-spec",
        "audit-plan",
        "calibrate",
        "validate-packs",
        "skills",
        "sync-bots",
        "verify-ledger",
        "recover",
        "scorecard",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let default_axioms = PackAxiomPolicy::default();

    // Baseline copy passes cleanly.
    assert!(validate_bot_packs(tmp.path(), &known_cmds, &default_axioms).is_ok());

    // Tamper A: ghost CLI command in role.json rejected.
    let audit_role_path = tmp.path().join("audit/role.json");
    let orig_audit_role = fs::read_to_string(&audit_role_path)?;
    fs::write(
        &audit_role_path,
        orig_audit_role.replace("\"audit-shard\"", "\"nonexistent-ghost-command\""),
    )?;
    assert!(validate_bot_packs(tmp.path(), &known_cmds, &default_axioms).is_err());
    fs::write(&audit_role_path, orig_audit_role)?;

    // Tamper B: missing SOUL.md rejected.
    fs::remove_file(tmp.path().join("ops/SOUL.md"))?;
    assert!(validate_bot_packs(tmp.path(), &known_cmds, &default_axioms).is_err());
    Ok(())
}

#[tokio::test]
async fn m3_gate_3_selective_tier_c_and_instant_edit_in_frame_aci_feedback() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let sock_dir = short_sock_dir()?;
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    fs::create_dir_all(repo.join("crates/rt-core/src/rt"))?;
    fs::write(
        repo.join("crates/rt-core/src/rt/ring.rs"),
        "pub fn push(x: u32) -> u32 { Some(x).unwrap() }\n",
    )?;

    let slot_mgr = SlotManager::new(&state)?;
    let slot = slot_mgr.provision_slot("slot-aci", &repo)?;

    // 1. Selective Tier C rejects P0 kernel containing production `.unwrap()` immediately!
    let bad_p0 = run_selective_tier_c(
        &slot,
        &FormalTargetSpec {
            crate_name: "rt-core".into(),
            crate_root_rel: "crates/rt-core".into(),
            p0_kernel: true,
            tool: FormalToolKind::Kani,
            harness_or_test: "verify_ring".into(),
            timeout_secs: 30,
        },
        SandboxMode::TransactionalAirlock,
        true,
        &RadarPolicy::default(),
    )
    .await?;
    assert_eq!(bad_p0.status, FormalVerificationStatus::Failed);
    assert!(!bad_p0.p0_static_invariants_clean);

    // Kani template generator emits valid #[cfg(kani)] harness.
    let kani_stub = generate_kani_harness_template("rt-core", "verify_ring", "len <= cap");
    assert!(kani_stub.contains("#[kani::proof]"));

    // 2. Instant SWE-agent ACI feedback on `edit_in_frame` (< 5 ms syntax + radar).
    let otel = OtelTraceWriter::new(state.join("otel.jsonl"))?;
    let token = CapToken::new(
        "tok-aci".into(),
        "run-aci".into(),
        "task-aci".into(),
        RoleKind::Worker,
        ToolName::default_tools_for_role(RoleKind::Worker),
        vec!["crates/rt-core".into()],
        vec!["crates/rt-core".into()],
        vec![DEFAULT_HELD_OUT_PREFIX.into()],
        20,
        64 * 1024,
        60,
        now_epoch_ms() + 300_000,
        None,
    )?;
    let server = OcapSocketServer::bind(
        sock_dir.path().join("aci.sock"),
        OcapMcpHandler::new(
            token,
            slot,
            None,
            otel,
            SandboxMode::TransactionalAirlock,
            false,
        ),
    )?;
    let client = connect_ocap_client(server.socket_path(), "aci-worker").await?;

    // Broken Rust syntax -> instant `syntax_ok = false`!
    let broken_syntax = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/rt-core/src/rt/ring.rs",
                "content": "pub fn broken( { let x = ; }\n",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    assert!(format!("{:?}", broken_syntax.content).contains("\\\"syntax_ok\\\":false"));

    // Valid syntax but forbidden RT `.unwrap()` + `Box::new` -> instant `radar_blocking_count >= 2`!
    let bad_rt = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/rt-core/src/rt/ring.rs",
                "content": "pub fn push(x: u32) -> Box<u32> { Box::new(Some(x).unwrap()) }\n",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let bad_rt_str = format!("{:?}", bad_rt.content);
    assert!(bad_rt_str.contains("\\\"syntax_ok\\\":true"));
    assert!(bad_rt_str.contains("\\\"radar_blocking_count\\\":2"));

    let _ = client.cancel().await;
    server.shutdown();
    Ok(())
}
