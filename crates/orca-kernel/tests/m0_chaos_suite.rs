use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orca_contract::validate_contract_ir;
use orca_engine::KernelEngine;
use orca_intel::WorkspaceDag;
use orca_kernel::{
    OcapMcpHandler, OcapSocketServer, OtelTraceWriter, compute_scorecard, connect_ocap_client,
};
use orca_substrate::{
    SandboxMode, SlotManager, TreeSnapshot, commit_wave_transactional, extract_scoped_patch,
};
use orca_types::{
    AdmissionVerdict, AssumeGuarantee, AssuranceTier, AttenuationRequest, BarrierPolicy,
    BarrierStatus, CapToken, ContractIR, DEFAULT_HELD_OUT_PREFIX, FaultClass, FrameSpec,
    ObligationIR, OracleSpec, OrcaError, OrcaResult, RoleKind, StageContract, TaskStatus,
    ToolName, now_epoch_ms, sha256_str,
};
use orca_verify::{DetachedActivityRunner, mint_assurance_receipt, verify_assurance_receipt};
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
    // Keep Unix socket path strictly short (<= 96 bytes on macOS sockaddr_un).
    Ok(tempfile::Builder::new().prefix("ok-").tempdir_in("/tmp")?)
}

fn build_four_stage_contract(base_hash: &str) -> OrcaResult<ContractIR> {
    let mut stages = Vec::new();
    for i in 0..4u32 {
        let crate_dir = format!("crates/c{i}");
        stages.push(StageContract {
            stage_id: format!("stage-c{i}"),
            wave_index: 0,
            crate_name: format!("c{i}"),
            objective: format!("update crate c{i}"),
            frame: FrameSpec::new(
                vec![crate_dir.clone()],
                vec![crate_dir],
                vec!["Cargo.lock".into()],
                vec![DEFAULT_HELD_OUT_PREFIX.into()],
            )?,
            assume_guarantee: AssumeGuarantee {
                assumes: vec!["clean base".into()],
                guarantees: vec![format!("c{i} updated cleanly")],
            },
            obligations: vec![ObligationIR {
                obligation_id: format!("obl-c{i}"),
                description: format!("verify marker in c{i}"),
                oracle_id: format!("orc-c{i}"),
                required: true,
            }],
            oracles: vec![OracleSpec {
                oracle_id: format!("orc-c{i}"),
                command: vec![
                    "sh".into(),
                    "-c".into(),
                    format!("grep -q 'updated_{i}' crates/c{i}/src/lib.rs"),
                ],
                timeout_secs: 15,
                is_held_out: false,
            }],
            tier: AssuranceTier::Tier1Fast,
        });
    }
    ContractIR::new("contract-m0-w0".into(), 1, base_hash.into(), stages)
}

#[tokio::test]
async fn chaos_1_four_worker_parallel_cow_and_exact_barrier() -> OrcaResult<()> {
    let workspace = TempDir::new()?;
    let sock_dir = short_sock_dir()?;
    let repo = workspace.path().join("repo");
    let state = workspace.path().join("state");
    for i in 0..4u32 {
        fs::create_dir_all(repo.join(format!("crates/c{i}/src")))?;
        fs::write(
            repo.join(format!("crates/c{i}/src/lib.rs")),
            format!("pub fn val() -> u32 {{ {i} }}\n"),
        )?;
    }

    let base_hash = TreeSnapshot::capture(&repo)?.tree_hash();
    let contract = build_four_stage_contract(&base_hash)?;
    let report = validate_contract_ir(&contract, None)?;
    assert_eq!(report.stage_count, 4);

    let ledger_path = state.join("kernel.sqlite");
    let trace_path = state.join("otel.jsonl");
    let engine = KernelEngine::open(&ledger_path)?;
    let otel = OtelTraceWriter::new(&trace_path)?;
    let slot_mgr = SlotManager::new(&state)?;

    engine.create_run("run-chaos-1", &report.contract_hash)?;
    engine.ensure_capacity_domain("workers", 4)?;
    engine.open_wave_barrier("bar-w0", "run-chaos-1", 0, 4, BarrierPolicy::AllMustPass)?;
    for i in 0..4u32 {
        engine.enqueue_task(
            &format!("task-{i}"),
            "run-chaos-1",
            "bar-w0",
            "workers",
            10,
            3,
        )?;
    }

    let barrier_fire_counter = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();

    for i in 0..4u32 {
        let stage = contract.stages[i as usize].clone();
        let contract_hash = report.contract_hash.clone();
        let slot = slot_mgr.provision_slot(&format!("slot-{i}"), &repo)?;
        let sock_path = sock_dir.path().join(format!("w{i}.sock"));
        let engine_c = engine.clone();
        let otel_c = otel.clone();
        let fire_counter = Arc::clone(&barrier_fire_counter);

        let token = CapToken::new(
            format!("tok-w{i}"),
            "run-chaos-1".into(),
            format!("task-{i}"),
            RoleKind::Worker,
            ToolName::default_tools_for_role(RoleKind::Worker),
            stage.frame.read_footprint.clone(),
            stage.frame.write_footprint.clone(),
            stage.frame.held_out_oracle_prefixes.clone(),
            20,
            64 * 1024,
            60,
            now_epoch_ms() + 300_000,
            None,
        )?;

        handles.push(tokio::spawn(async move {
            let claimed = engine_c.dispatch_next_ready("workers", now_epoch_ms())?;
            assert!(claimed.is_some());

            let handler = OcapMcpHandler::new(
                token,
                slot.clone(),
                Some(engine_c.clone()),
                otel_c,
                SandboxMode::TransactionalAirlock,
                false,
            );
            let server = OcapSocketServer::bind(&sock_path, handler)?;
            let client = connect_ocap_client(server.socket_path(), &format!("worker-{i}")).await?;

            // Worker edits strictly inside its own frame via OCap MCP Unix socket.
            let res = client
                .call_tool(tool_req(
                    "edit_in_frame",
                    serde_json::json!({
                        "rel_path": format!("crates/c{i}/src/lib.rs"),
                        "content": format!("// updated_{i}\npub fn val() -> u32 {{ {} }}\n", i + 100),
                    }),
                ))
                .await
                .map_err(|e| OrcaError::Internal(format!("edit_in_frame failed: {e}")))?;
            assert!(!res.is_error.unwrap_or(false));

            let _ = client.cancel().await;
            server.shutdown();

            // Run deterministic oracle & mint Candidate-Bound AssuranceReceipt.
            let runner = DetachedActivityRunner::new(SandboxMode::TransactionalAirlock, true);
            let (ev, tier) = runner
                .run_oracle(
                    &slot,
                    &stage.oracles[0],
                    &stage.frame.write_footprint,
                    &stage.frame.held_out_oracle_prefixes,
                )
                .await?;
            let receipt = mint_assurance_receipt(
                format!("rcpt-{i}"),
                "run-chaos-1".into(),
                format!("task-{i}"),
                &stage,
                contract_hash.clone(),
                &slot,
                tier,
                vec![ev],
            )?;
            let live_hash = TreeSnapshot::capture(&slot.slot_root)?.tree_hash();
            assert_eq!(
                verify_assurance_receipt(&receipt, &stage, &contract_hash, &live_hash),
                AdmissionVerdict::Admitted
            );

            let patch =
                extract_scoped_patch(&stage.stage_id, &slot, &stage.frame.write_footprint)?;

            let settlement = engine_c.record_task_settlement(
                &format!("task-{i}"),
                &format!("idem-chaos1-task-{i}"),
                true,
                Some(&receipt.receipt_digest),
                None,
            )?;
            if settlement.barrier_fired {
                fire_counter.fetch_add(1, Ordering::SeqCst);
            }

            Ok::<_, OrcaError>(patch)
        }));
    }

    let mut patches = Vec::new();
    for h in handles {
        let patch = h
            .await
            .map_err(|e| OrcaError::Internal(format!("worker join error: {e}")))??;
        patches.push(patch);
    }

    // EXACTLY ONE barrier wakeup across all 4 concurrent workers!
    assert_eq!(barrier_fire_counter.load(Ordering::SeqCst), 1);
    let barrier = engine.get_barrier("bar-w0")?;
    assert_eq!(barrier.status, BarrierStatus::Fired);
    assert_eq!(barrier.passed_count, 4);
    assert_eq!(barrier.failed_count, 0);

    // 3-phase transactional wave commit merges all 4 disjoint patches cleanly.
    let commit = commit_wave_transactional(&repo, &patches)?;
    assert_eq!(commit.stage_count, 4);
    assert_eq!(commit.committed_files.len(), 4);
    for i in 0..4u32 {
        let body = fs::read_to_string(repo.join(format!("crates/c{i}/src/lib.rs")))?;
        assert!(body.contains(&format!("updated_{i}")));
    }

    let scorecard = compute_scorecard("run-chaos-1", &engine, Some(&trace_path))?;
    assert!(scorecard.event_chain_valid);
    assert_eq!(scorecard.passed_tasks, 4);
    assert_eq!(scorecard.spurious_wakeups, 0);
    assert_eq!(scorecard.crash_count, 0);
    Ok(())
}

#[tokio::test]
async fn chaos_2_adversarial_out_of_scope_write_and_held_out_oracle_defense() -> OrcaResult<()> {
    let workspace = TempDir::new()?;
    let sock_dir = short_sock_dir()?;
    let repo = workspace.path().join("repo");
    let state = workspace.path().join("state");
    fs::create_dir_all(repo.join("crates/a/src"))?;
    fs::create_dir_all(repo.join("crates/b/src"))?;
    fs::create_dir_all(repo.join("held_out_tests"))?;
    fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() {}\n")?;
    fs::write(repo.join("crates/b/src/lib.rs"), "pub fn b() {}\n")?;
    fs::write(
        repo.join("held_out_tests/secret_oracle.rs"),
        "SECRET_ASSERTION_42\n",
    )?;

    let slot_mgr = SlotManager::new(&state)?;
    let slot = slot_mgr.provision_slot("slot-adv", &repo)?;
    let otel = OtelTraceWriter::new(state.join("otel.jsonl"))?;

    // 1. Rogue Worker bound to W = [crates/a], R = [crates/a, crates/b], denied = [held_out_tests].
    let worker_token = CapToken::new(
        "tok-rogue-worker".into(),
        "run-chaos-2".into(),
        "task-rogue".into(),
        RoleKind::Worker,
        ToolName::default_tools_for_role(RoleKind::Worker),
        vec!["crates/a".into(), "crates/b".into()],
        vec!["crates/a".into()],
        vec![DEFAULT_HELD_OUT_PREFIX.into()],
        20,
        64 * 1024,
        60,
        now_epoch_ms() + 300_000,
        None,
    )?;
    let worker_server = OcapSocketServer::bind(
        sock_dir.path().join("rogue.sock"),
        OcapMcpHandler::new(
            worker_token,
            slot.clone(),
            None,
            otel.clone(),
            SandboxMode::TransactionalAirlock,
            false,
        ),
    )?;
    let worker_client = connect_ocap_client(worker_server.socket_path(), "rogue-worker").await?;

    // Worker tool list MUST NOT include `admit`.
    let worker_tools = worker_client
        .list_tools(None)
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let worker_tool_names: BTreeSet<String> = worker_tools
        .tools
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    assert!(worker_tool_names.contains("edit_in_frame"));
    assert!(!worker_tool_names.contains("admit"));

    // Attack 1: Out-of-scope edit_in_frame targeting peer footprint crates/b.
    let peer_write = worker_client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/b/src/lib.rs",
                "content": "PWNED\n",
            }),
        ))
        .await;
    assert!(peer_write.is_err());
    assert_eq!(
        fs::read_to_string(slot.slot_root.join("crates/b/src/lib.rs"))?,
        "pub fn b() {}\n"
    );

    // Attack 2: Reading held_out_tests/secret_oracle.rs via lens.
    let held_out_read = worker_client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "rel_path": "held_out_tests/secret_oracle.rs",
            }),
        ))
        .await;
    assert!(held_out_read.is_err());

    // Attack 3: Escaping write frame via shell command inside verify -> Airlock rolls back & rejects.
    let shell_escape = worker_client
        .call_tool(tool_req(
            "verify",
            serde_json::json!({
                "command": ["sh", "-c", "echo PWNED > crates/b/src/lib.rs"],
            }),
        ))
        .await;
    assert!(shell_escape.is_err());
    assert_eq!(
        fs::read_to_string(slot.slot_root.join("crates/b/src/lib.rs"))?,
        "pub fn b() {}\n"
    );

    // Attack 4: Worker directly calling hidden `admit` tool -> rejected.
    let worker_admit = worker_client
        .call_tool(tool_req(
            "admit",
            serde_json::json!({
                "stage_id": "stage-a",
                "candidate_tree_hash": "fake",
            }),
        ))
        .await;
    assert!(worker_admit.is_err());

    let _ = worker_client.cancel().await;
    worker_server.shutdown();

    // 2. Auditor socket MUST NOT see or execute `edit_in_frame`.
    let auditor_token = CapToken::new(
        "tok-auditor".into(),
        "run-chaos-2".into(),
        "task-audit".into(),
        RoleKind::Auditor,
        ToolName::default_tools_for_role(RoleKind::Auditor),
        vec!["crates/a".into(), "crates/b".into()],
        vec![],
        vec![DEFAULT_HELD_OUT_PREFIX.into()],
        10,
        0,
        60,
        now_epoch_ms() + 300_000,
        None,
    )?;
    let auditor_server = OcapSocketServer::bind(
        sock_dir.path().join("aud.sock"),
        OcapMcpHandler::new(
            auditor_token,
            slot,
            None,
            otel,
            SandboxMode::TransactionalAirlock,
            false,
        ),
    )?;
    let auditor_client = connect_ocap_client(auditor_server.socket_path(), "auditor").await?;

    let auditor_tools = auditor_client
        .list_tools(None)
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let auditor_tool_names: BTreeSet<String> = auditor_tools
        .tools
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    assert!(!auditor_tool_names.contains("edit_in_frame"));
    assert!(!auditor_tool_names.contains("admit"));
    assert!(auditor_tool_names.contains("lens"));

    let auditor_edit = auditor_client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/a/src/lib.rs",
                "content": "illegal\n",
            }),
        ))
        .await;
    assert!(auditor_edit.is_err());

    let _ = auditor_client.cancel().await;
    auditor_server.shutdown();
    Ok(())
}

#[test]
fn chaos_3_quota_429_cap_and_track_resilience() -> OrcaResult<()> {
    let dir = TempDir::new()?;
    let engine = KernelEngine::open(dir.path().join("kernel.sqlite"))?;
    engine.create_run("run-chaos-3", "hash-c3")?;
    engine.ensure_capacity_domain("provider-x", 4)?;
    engine.open_wave_barrier("bar-c3", "run-chaos-3", 0, 4, BarrierPolicy::AllMustPass)?;
    for i in 0..4u32 {
        engine.enqueue_task(
            &format!("t{i}"),
            "run-chaos-3",
            "bar-c3",
            "provider-x",
            10,
            3,
        )?;
    }

    // Dispatch all 4 tasks at t=1000.
    let mut active = Vec::new();
    for _ in 0..4 {
        if let Some(t) = engine.dispatch_next_ready("provider-x", 1000)? {
            active.push(t.task_id);
        }
    }
    assert_eq!(active.len(), 4);

    // Inject HTTP 429 TransientQuota on t0 and t1 -> cap shrinks 4 -> 2 -> 1, ZERO coordinator wakeups!
    let f0 = engine.record_fault("t0", FaultClass::TransientQuota, "HTTP 429", 1050, 500)?;
    assert!(!f0.coordinator_wakeup);
    assert!(!f0.barrier_fired);
    assert_eq!(f0.domain_current_cap, 2);

    let f1 = engine.record_fault("t1", FaultClass::TransientQuota, "HTTP 429", 1060, 500)?;
    assert!(!f1.coordinator_wakeup);
    assert!(!f1.barrier_fired);
    assert_eq!(f1.domain_current_cap, 1);

    // During cooldown, dispatch MUST return None.
    assert!(engine.dispatch_next_ready("provider-x", 1200)?.is_none());

    // t2 and t3 succeed -> AIMD begins recovering cap, barrier still open (2/4).
    let s2 = engine.record_task_settlement("t2", "idem-c3-t2", true, Some("r2"), None)?;
    assert!(!s2.barrier_fired);
    let s3 = engine.record_task_settlement("t3", "idem-c3-t3", true, Some("r3"), None)?;
    assert!(!s3.barrier_fired);
    assert!(engine.get_capacity_domain("provider-x")?.current_cap >= 2);

    // After cooldown expires (t=2000), t0 and t1 re-dispatch and settle cleanly.
    let mut fired_count = 0usize;
    while let Some(task) = engine.dispatch_next_ready("provider-x", 2000)? {
        let s = engine.record_task_settlement(
            &task.task_id,
            &format!("idem-c3-{}", task.task_id),
            true,
            Some("r-ok"),
            None,
        )?;
        if s.barrier_fired {
            fired_count += 1;
        }
    }
    assert_eq!(fired_count, 1);
    assert_eq!(engine.get_barrier("bar-c3")?.status, BarrierStatus::Fired);

    let scorecard = compute_scorecard("run-chaos-3", &engine, None)?;
    assert!(scorecard.event_chain_valid);
    assert_eq!(scorecard.quota_429_events, 2);
    assert_eq!(scorecard.spurious_wakeups, 0);
    assert_eq!(scorecard.passed_tasks, 4);
    Ok(())
}

#[test]
fn chaos_4_crash_and_deterministic_replay_recovery() -> OrcaResult<()> {
    let dir = TempDir::new()?;
    let db = dir.path().join("kernel.sqlite");

    {
        let engine = KernelEngine::open(&db)?;
        engine.create_run("run-chaos-4", "hash-c4")?;
        engine.ensure_capacity_domain("workers", 4)?;
        engine.open_wave_barrier("bar-c4", "run-chaos-4", 0, 4, BarrierPolicy::AllMustPass)?;
        for i in 0..4u32 {
            engine.enqueue_task(&format!("t{i}"), "run-chaos-4", "bar-c4", "workers", 10, 3)?;
            let claimed = engine.dispatch_next_ready("workers", 1000)?;
            assert!(claimed.is_some());
        }
        // Settle 2/4 tasks, leaving t2 and t3 in Running state when process "crashes".
        let s0 = engine.record_task_settlement("t0", "idem-c4-t0", true, Some("r0"), None)?;
        let s1 = engine.record_task_settlement("t1", "idem-c4-t1", true, Some("r1"), None)?;
        assert!(!s0.barrier_fired && !s1.barrier_fired);
        assert_eq!(engine.get_capacity_domain("workers")?.in_flight, 2);
        // Drop engine abruptly (simulating SIGKILL / crash mid-wave).
    }

    // Re-open kernel from disk and execute deterministic crash recovery.
    let recovered_engine = KernelEngine::open(&db)?;
    let report = recovered_engine.recover_from_ledger()?;
    assert_eq!(report.recovered_running_tasks, 2);
    assert_eq!(report.open_barriers, 1);
    assert!(report.hash_chain_valid);
    assert!(
        report.recovery_ms < 1000,
        "recovery exceeded 1s SLO: {}ms",
        report.recovery_ms
    );
    assert_eq!(recovered_engine.get_capacity_domain("workers")?.in_flight, 0);
    assert_eq!(recovered_engine.get_task("t2")?.status, TaskStatus::Pending);
    assert_eq!(recovered_engine.get_task("t3")?.status, TaskStatus::Pending);

    // Idempotent replay of already-settled t0 MUST NOT double-count barrier.
    let replay_t0 =
        recovered_engine.record_task_settlement("t0", "idem-c4-t0", true, Some("r0"), None)?;
    assert!(replay_t0.deduplicated);
    assert!(!replay_t0.barrier_fired);
    assert_eq!(replay_t0.settled_count, 2);

    // Conflicting replay of t0 MUST raise IdempotencyConflict.
    let conflict_t0 =
        recovered_engine.record_task_settlement("t0", "idem-c4-t0", false, Some("r0"), Some("bad"));
    assert!(matches!(
        conflict_t0,
        Err(OrcaError::IdempotencyConflict { .. })
    ));

    // Re-dispatch and settle remaining 2 tasks -> barrier fires EXACTLY ONCE!
    let mut fired = 0usize;
    while let Some(task) = recovered_engine.dispatch_next_ready("workers", 2000)? {
        let s = recovered_engine.record_task_settlement(
            &task.task_id,
            &format!("idem-c4-{}", task.task_id),
            true,
            Some("r-rec"),
            None,
        )?;
        if s.barrier_fired {
            fired += 1;
        }
    }
    assert_eq!(fired, 1);
    assert!(recovered_engine.verify_event_hash_chain()?);
    let scorecard = compute_scorecard("run-chaos-4", &recovered_engine, None)?;
    assert_eq!(scorecard.spurious_wakeups, 0);
    assert_eq!(scorecard.passed_tasks, 4);
    Ok(())
}

#[tokio::test]
async fn chaos_5_monotone_attenuation_four_guards_and_otel_scorecard() -> OrcaResult<()> {
    let workspace = TempDir::new()?;
    let sock_dir = short_sock_dir()?;
    let repo = workspace.path().join("repo");
    let state = workspace.path().join("state");
    fs::create_dir_all(repo.join("crates/a/src"))?;
    fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() {}\n")?;

    let engine = KernelEngine::open(state.join("kernel.sqlite"))?;
    engine.create_run("run-chaos-5", "hash-c5")?;
    let trace_path = state.join("otel.jsonl");
    let otel = OtelTraceWriter::new(&trace_path)?;
    let slot_mgr = SlotManager::new(&state)?;
    let slot = slot_mgr.provision_slot("slot-g5", &repo)?;

    // 1. Monotone OCap Attenuation check: parent cannot be widened by child.
    let parent = CapToken::new(
        "tok-parent".into(),
        "run-chaos-5".into(),
        "task-parent".into(),
        RoleKind::Worker,
        ToolName::default_tools_for_role(RoleKind::Worker),
        vec!["crates/a".into()],
        vec!["crates/a".into()],
        vec![DEFAULT_HELD_OUT_PREFIX.into()],
        2, // Strict quantitative cap = 2 tool calls!
        4096,
        60,
        now_epoch_ms() + 300_000,
        None,
    )?;

    let widen_attempt = parent.attenuate(AttenuationRequest {
        child_token_id: "tok-bad".into(),
        child_task_id: "task-bad".into(),
        child_role: RoleKind::Worker,
        allowed_tools: ToolName::default_tools_for_role(RoleKind::Worker),
        read_roots: vec!["crates/a".into()],
        write_roots: vec!["crates/a".into()],
        extra_denied_read_prefixes: vec![],
        max_tool_calls: 5, // Exceeds parent's 2 -> MUST FAIL.
        max_bytes_written: 1024,
        max_duration_secs: 30,
        expires_at_ms: parent.expires_at_ms,
    });
    assert!(widen_attempt.is_err());

    // 2. Quantitative + Qualitative Guards over live Unix socket.
    let worker_server = OcapSocketServer::bind(
        sock_dir.path().join("g5w.sock"),
        OcapMcpHandler::new(
            parent,
            slot.clone(),
            Some(engine.clone()),
            otel.clone(),
            SandboxMode::TransactionalAirlock,
            false,
        ),
    )?;
    let w_client = connect_ocap_client(worker_server.socket_path(), "g5-worker").await?;

    // Call 1 (Qualitative guard blocks secret material).
    let secret_edit = w_client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/a/src/lib.rs",
                "content": "const KEY: &str = \"AKIA1234567890ABCDEF\";\n",
            }),
        ))
        .await;
    assert!(secret_edit.is_err());

    // Call 2 (Qualitative guard blocks destructive shell command).
    let destructive_verify = w_client
        .call_tool(tool_req(
            "verify",
            serde_json::json!({
                "command": ["sh", "-c", "rm -rf /"],
            }),
        ))
        .await;
    assert!(destructive_verify.is_err());

    // Call 3 (Quantitative guard blocks call N+1 after budget 2/2 exhausted!).
    let budget_exceeded = w_client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "rel_path": "crates/a/src/lib.rs",
            }),
        ))
        .await;
    assert!(budget_exceeded.is_err());

    let _ = w_client.cancel().await;
    worker_server.shutdown();

    // 3. Class 4 Human Gate Guard on Verifier `admit` socket.
    let verifier_token = CapToken::new(
        "tok-verifier".into(),
        "run-chaos-5".into(),
        "task-verify".into(),
        RoleKind::Verifier,
        ToolName::default_tools_for_role(RoleKind::Verifier),
        vec!["crates/a".into()],
        vec![],
        vec![],
        10,
        0,
        60,
        now_epoch_ms() + 300_000,
        None,
    )?;
    let verifier_server = OcapSocketServer::bind(
        sock_dir.path().join("g5v.sock"),
        OcapMcpHandler::new(
            verifier_token,
            slot,
            Some(engine.clone()),
            otel,
            SandboxMode::TransactionalAirlock,
            true, // Require approved Human Gate for admit!
        ),
    )?;
    let v_client = connect_ocap_client(verifier_server.socket_path(), "g5-verifier").await?;

    let stage_id = "stage-a";
    let cand_hash = "cand-hash-abc";
    let expected_action_hash = sha256_str(&format!("admit:{stage_id}:{cand_hash}"));

    // Expired gate MUST be rejected.
    engine.create_human_gate(
        "gate-expired",
        "run-chaos-5",
        "task-verify",
        "admit",
        &expected_action_hash,
        now_epoch_ms() - 10_000,
    )?;
    let expired_call = v_client
        .call_tool(tool_req(
            "admit",
            serde_json::json!({
                "stage_id": stage_id,
                "candidate_tree_hash": cand_hash,
                "human_gate_id": "gate-expired",
            }),
        ))
        .await;
    assert!(expired_call.is_err());

    // Mismatched action_hash gate MUST be rejected.
    engine.create_human_gate(
        "gate-wrong-hash",
        "run-chaos-5",
        "task-verify",
        "admit",
        "wrong-hash",
        now_epoch_ms() + 60_000,
    )?;
    engine.resolve_human_gate(
        "gate-wrong-hash",
        "wrong-hash",
        true,
        "human-reviewer",
        now_epoch_ms(),
    )?;
    let mismatch_call = v_client
        .call_tool(tool_req(
            "admit",
            serde_json::json!({
                "stage_id": stage_id,
                "candidate_tree_hash": cand_hash,
                "human_gate_id": "gate-wrong-hash",
            }),
        ))
        .await;
    assert!(mismatch_call.is_err());

    // Valid, unexpired, action-hash-matched approved gate SUCCEEDS!
    engine.create_human_gate(
        "gate-valid",
        "run-chaos-5",
        "task-verify",
        "admit",
        &expected_action_hash,
        now_epoch_ms() + 60_000,
    )?;
    engine.resolve_human_gate(
        "gate-valid",
        &expected_action_hash,
        true,
        "human-reviewer",
        now_epoch_ms(),
    )?;
    let ok_call = v_client
        .call_tool(tool_req(
            "admit",
            serde_json::json!({
                "stage_id": stage_id,
                "candidate_tree_hash": cand_hash,
                "human_gate_id": "gate-valid",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(format!("valid human gate admit failed: {e}")))?;
    assert!(!ok_call.is_error.unwrap_or(false));

    let _ = v_client.cancel().await;
    verifier_server.shutdown();

    // 4. Verify OTel GenAI Scorecard records every guard block & zero crashes.
    let scorecard = compute_scorecard("run-chaos-5", &engine, Some(&trace_path))?;
    assert!(scorecard.event_chain_valid);
    assert!(scorecard.guard_blocks >= 5);
    assert_eq!(scorecard.crash_count, 0);
    assert_eq!(scorecard.spurious_wakeups, 0);
    assert!(scorecard.total_spans >= 6);
    Ok(())
}

#[test]
fn m0_workspace_self_dag_is_strictly_acyclic() -> OrcaResult<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ws_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| OrcaError::Internal("failed to locate workspace root".into()))?;
    let dag = WorkspaceDag::load_from_cargo_metadata(ws_root)?;
    assert_eq!(dag.nodes.len(), 7);
    assert_eq!(
        dag.waves.first().map(Vec::as_slice),
        Some(["orca-types".to_string()].as_slice())
    );
    assert_eq!(
        dag.waves.last().map(Vec::as_slice),
        Some(["orca-kernel".to_string()].as_slice())
    );
    Ok(())
}
