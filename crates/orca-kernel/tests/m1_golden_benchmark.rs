use std::fs;
use std::path::Path;
use std::time::Instant;

use orca_contract::{
    compile_contract_from_dag, compile_quotient_fix_contract, project_push_capsule,
};
use orca_intel::{StackedFactStore, WorkspaceDag};
use orca_kernel::{OcapMcpHandler, OcapSocketServer, OtelTraceWriter, connect_ocap_client};
use orca_substrate::{SandboxMode, SlotManager};
use orca_types::{
    ApiChangeKind, AuditFinding, CapToken, DEFAULT_HELD_OUT_PREFIX, FindingSeverity,
    MAX_PUSH_CAPSULE_LINES, OrcaError, OrcaResult, RoleKind, ToolName, now_epoch_ms,
};
use rmcp::model::CallToolRequestParams;
use tempfile::TempDir;

fn generate_large_impl_source(struct_name: &str, method_prefix: &str, method_count: usize) -> String {
    let mut src = format!(
        "pub struct {struct_name} {{\n    pub state: i64,\n    pub counter: u64,\n}}\n\nimpl {struct_name} {{\n"
    );
    for idx in 0..method_count {
        src.push_str(&format!(
            "    pub fn {method_prefix}_{idx:02}(&mut self, input: i64) -> i64 {{\n\
             \x20       let step_a = input.saturating_add({idx});\n\
             \x20       let step_b = step_a.saturating_mul(2);\n\
             \x20       let clamped = step_b.clamp(-10_000, 10_000);\n\
             \x20       self.state = self.state.saturating_add(clamped);\n\
             \x20       self.counter = self.counter.saturating_add(1);\n\
             \x20       let digest = self.state ^ (self.counter as i64);\n\
             \x20       digest.saturating_add({idx})\n\
             \x20   }}\n\n"
        ));
    }
    src.push_str("}\n");
    src
}

fn create_hermetic_multi_crate_workspace(repo: &Path) -> OrcaResult<()> {
    let crates = [
        ("demo-protocol", vec![]),
        ("demo-engine", vec!["demo-protocol"]),
        ("demo-session", vec!["demo-protocol", "demo-engine"]),
        ("demo-harness", vec!["demo-protocol", "demo-session"]),
        ("demo-workspace", vec!["demo-protocol", "demo-harness"]),
    ];
    let members = crates
        .iter()
        .map(|(name, _)| format!("    \"crates/{name}\""))
        .collect::<Vec<_>>()
        .join(",\n");
    fs::create_dir_all(repo)?;
    fs::write(
        repo.join("Cargo.toml"),
        format!("[workspace]\nresolver = \"3\"\nmembers = [\n{members},\n]\n"),
    )?;

    for (name, deps) in &crates {
        let cdir = repo.join("crates").join(name);
        fs::create_dir_all(cdir.join("src"))?;
        let mut manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
        );
        if !deps.is_empty() {
            manifest.push_str("\n[dependencies]\n");
            for dep in deps {
                manifest.push_str(&format!("{dep} = {{ path = \"../{dep}\" }}\n"));
            }
        }
        fs::write(cdir.join("Cargo.toml"), manifest)?;
    }

    fs::write(
        repo.join("crates/demo-protocol/src/lib.rs"),
        "pub struct FramePacket { pub id: u64, pub payload: i64 }\npub fn build_packet(id: u64, payload: i64) -> FramePacket { FramePacket { id, payload } }\n",
    )?;
    // Two large impl blocks (> 250 lines each) in demo-engine & demo-session!
    fs::write(
        repo.join("crates/demo-engine/src/lib.rs"),
        format!(
            "use demo_protocol::FramePacket;\npub fn apply_transport(pkt: &FramePacket) -> i64 {{ pkt.payload }}\n\n{}",
            generate_large_impl_source("EnginePipeline", "sync_graph_stage", 32)
        ),
    )?;
    fs::write(
        repo.join("crates/demo-session/src/lib.rs"),
        format!(
            "use demo_protocol::FramePacket;\npub fn forward_packet(pkt: &FramePacket) -> i64 {{ demo_engine::apply_transport(pkt) }}\n\n{}",
            generate_large_impl_source("SessionController", "reconcile_route", 30)
        ),
    )?;
    fs::write(
        repo.join("crates/demo-harness/src/lib.rs"),
        format!(
            "use demo_protocol::FramePacket;\npub fn route_turn(pkt: &FramePacket) -> i64 {{ demo_session::forward_packet(pkt) }}\n\n{}",
            generate_large_impl_source("CrewOrchestrator", "dispatch_turn", 26)
        ),
    )?;
    fs::write(
        repo.join("crates/demo-workspace/src/lib.rs"),
        "use demo_protocol::build_packet;\npub fn render_shell() -> i64 { demo_harness::route_turn(&build_packet(1, 42)) }\n",
    )?;
    Ok(())
}

fn tool_req(name: &'static str, val: serde_json::Value) -> CallToolRequestParams {
    let req = CallToolRequestParams::new(name);
    match val {
        serde_json::Value::Object(map) => req.with_arguments(map),
        _ => req,
    }
}

fn short_sock_dir() -> OrcaResult<TempDir> {
    Ok(tempfile::Builder::new().prefix("m1-").tempdir_in("/tmp")?)
}

#[test]
fn m1_gate_1_and_2_hermetic_100pct_large_impl_recall_and_sub_ms_queries() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("synthetic-ws");
    create_hermetic_multi_crate_workspace(&repo)?;

    let db_path = tmp.path().join("base.facts.db");
    let store = StackedFactStore::open_base(&repo, &db_path)?;
    let stats = store.index_workspace()?;

    assert_eq!(stats.crate_count, 5, "expected 5 crates in hermetic workspace");
    assert_eq!(stats.files_indexed, 5);
    assert_eq!(
        stats.impl_method_count,
        32 + 30 + 26,
        "expected 100% recall of all 88 impl methods across 3 large impl blocks"
    );

    // Gate 1: Verify 100% method extraction inside ALL `impl` blocks > 220 lines!
    let large_impls = store.list_large_impl_methods(220)?;
    assert_eq!(
        large_impls.len(),
        3,
        "expected all 3 synthetic >220L impl blocks to be recovered"
    );
    let methods_in_large_impls: usize = large_impls.iter().map(|(_, ms)| ms.len()).sum();
    assert_eq!(
        methods_in_large_impls, 88,
        "S-Glean must recover 100% (88/88) of methods inside >220L impl blocks"
    );
    for (imp, methods) in &large_impls {
        for m in methods {
            assert_eq!(m.parent_id.as_deref(), Some(imp.symbol_id.as_str()));
            assert!(m.start_line >= imp.start_line && m.end_line <= imp.end_line);
        }
    }

    // Verify hierarchical skeleton on a file with a large impl block surfaces its nested methods.
    if let Some((sample_imp, sample_methods)) = large_impls
        .iter()
        .find(|(_, ms)| !ms.is_empty())
    {
        let skel = store.hierarchical_skeleton(&sample_imp.rel_path)?;
        let skel_joined = skel.join("\n");
        for m in sample_methods.iter().take(5) {
            assert!(
                skel_joined.contains(&m.name),
                "hierarchical skeleton for {} missed nested method {}",
                sample_imp.rel_path,
                m.name
            );
        }
    }

    // Gate 2: Benchmark 120 warm queries -> P50 latency MUST be < 1.0 ms!
    let sample_queries = [
        "EnginePipeline",
        "SessionController",
        "CrewOrchestrator",
        "sync_graph_stage_15",
        "apply_transport",
    ];
    let mut latencies_us = Vec::with_capacity(120);
    for _ in 0..24 {
        for q in &sample_queries {
            let t0 = Instant::now();
            let hits = store.lookup_symbol(q, 10)?;
            assert!(!hits.is_empty(), "expected symbol hit for '{q}'");
            latencies_us.push(t0.elapsed().as_micros());
        }
    }
    latencies_us.sort_unstable();
    let p50_us = latencies_us[latencies_us.len() / 2];
    let p99_us = latencies_us[(latencies_us.len() * 99) / 100];
    eprintln!(
        "[M1 HERMETIC BENCHMARK] crates={} files={} nodes={} total_impl_methods={} large_impl_blocks(>220L)={} methods_in_large_impls={} index_ms={} query_p50_us={} query_p99_us={}",
        stats.crate_count,
        stats.files_indexed,
        stats.node_count,
        stats.impl_method_count,
        large_impls.len(),
        methods_in_large_impls,
        stats.duration_ms,
        p50_us,
        p99_us
    );
    assert!(
        p50_us < 1000,
        "S-Glean P50 query latency exceeded 1ms SLO: {p50_us}us"
    );
    Ok(())
}

#[test]
fn m1_gate_3_overlay_delta_and_salsa_early_cutoff() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");

    fs::create_dir_all(repo.join("crates/proto/src"))?;
    fs::create_dir_all(repo.join("crates/engine/src"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/proto\", \"crates/engine\"]\n",
    )?;
    fs::write(
        repo.join("crates/proto/Cargo.toml"),
        "[package]\nname = \"proto\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        repo.join("crates/engine/Cargo.toml"),
        "[package]\nname = \"engine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nproto = { path = \"../proto\" }\n",
    )?;
    fs::write(
        repo.join("crates/proto/src/lib.rs"),
        r#"
pub enum EngineMode {
    Idle,
    Playing,
}

pub fn process_frame(sample: f32) -> f32 {
    let scaled = sample * 0.5;
    scaled
}
"#,
    )?;
    fs::write(
        repo.join("crates/engine/src/lib.rs"),
        r#"
use proto::{EngineMode, process_frame};

pub fn run_tick(mode: EngineMode, x: f32) -> f32 {
    match mode {
        EngineMode::Playing => process_frame(x),
        _ => 0.0,
    }
}
"#,
    )?;

    let base_store = StackedFactStore::open_base(&repo, state.join("base.facts.db"))?;
    base_store.index_workspace()?;

    let slot_mgr = SlotManager::new(&state)?;
    let slot = slot_mgr.provision_slot("slot-ec", &repo)?;
    let stacked = base_store.with_overlay(&slot.slot_root, state.join("overlay.ec.db"))?;

    // Case A: Private body-only edit -> Salsa Early Cutoff MUST fire (zero downstream invalidation!).
    fs::write(
        slot.slot_root.join("crates/proto/src/lib.rs"),
        r#"
pub enum EngineMode {
    Idle,
    Playing,
}

pub fn process_frame(sample: f32) -> f32 {
    let scaled = sample * 0.75; // body changed, public signature unchanged!
    scaled
}
"#,
    )?;
    let ovl_a = stacked.update_overlay_files(&["crates/proto/src/lib.rs".into()])?;
    assert_eq!(ovl_a.files_reindexed, 1);
    assert!(ovl_a.duration_ms < 250);

    let sketch_a = stacked.compute_semantic_diff_sketch("sha-base", "sha-body")?;
    assert!(sketch_a.early_cutoff_crates.contains(&"proto".to_string()));
    assert!(sketch_a.invalidated_crates.is_empty());
    assert!(sketch_a.public_api_changes.is_empty());

    // Case B: Public signature change + new enum variant -> invalidates downstream + directed impact + wildcard match!
    fs::write(
        slot.slot_root.join("crates/proto/src/lib.rs"),
        r#"
pub enum EngineMode {
    Idle,
    Playing,
    BypassedCrashed,
}

pub fn process_frame(sample: f32, gain: f32) -> f32 {
    sample * gain
}
"#,
    )?;
    let _ = stacked.update_overlay_files(&["crates/proto/src/lib.rs".into()])?;
    let sketch_b = stacked.compute_semantic_diff_sketch("sha-base", "sha-api")?;
    assert!(sketch_b.invalidated_crates.contains(&"proto".to_string()));
    assert!(
        sketch_b
            .public_api_changes
            .iter()
            .any(|c| c.change == ApiChangeKind::SignatureChanged
                && c.qualified_name.ends_with("process_frame"))
    );
    assert!(
        sketch_b
            .public_api_changes
            .iter()
            .any(|c| c.change == ApiChangeKind::EnumVariantAdded
                && c.qualified_name.ends_with("BypassedCrashed"))
    );
    assert!(
        sketch_b
            .directed_impact
            .iter()
            .any(|d| !d.wildcard_match_sites.is_empty())
    );
    Ok(())
}

#[test]
fn m1_gate_4_push_capsule_400l_budget_and_quotient_fix_hermetic() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("capsule-ws");
    create_hermetic_multi_crate_workspace(&repo)?;

    let db_path = tmp.path().join("caps.facts.db");
    let dag = WorkspaceDag::load_from_cargo_metadata(&repo)?;
    let store = StackedFactStore::open_base(&repo, &db_path)?;
    store.index_workspace()?;

    let targets = vec![
        "demo-protocol".to_string(),
        "demo-engine".to_string(),
        "demo-session".to_string(),
        "demo-harness".to_string(),
        "demo-workspace".to_string(),
    ];
    let contract = compile_contract_from_dag(
        "hermetic-m1",
        "base-head",
        &dag,
        &targets,
        "Verify multi-crate contract projection",
    )?;

    let budgets = orca_types::BudgetPolicy::default();
    for stage in &contract.stages {
        let capsule = project_push_capsule(
            &contract,
            &stage.stage_id,
            &store,
            Some(&dag),
            &[],
            &budgets,
            Some(MAX_PUSH_CAPSULE_LINES),
        )?;
        assert!(
            capsule.total_lines <= MAX_PUSH_CAPSULE_LINES,
            "Push Capsule for {} exceeded 400L hard budget: {}L",
            stage.stage_id,
            capsule.total_lines
        );
        assert!(capsule.markdown.contains("## 1. Obligations & Guarantees"));
        assert!(capsule.markdown.contains("## 2. Upstream Public Interfaces"));
        assert!(capsule.markdown.contains("## 3. Target Hierarchical Skeleton"));
        assert!(capsule.markdown.contains("## 4. Public Oracles & Unified Pull Lens"));
        eprintln!(
            "[M1 CAPSULE] stage={} total={}L (env={}L up={}L skel+slice={}L orc={}L)",
            capsule.stage_id,
            capsule.total_lines,
            capsule.envelope_lines,
            capsule.upstream_interface_lines,
            capsule.target_skeleton_slice_lines,
            capsule.oracle_pull_lines
        );
    }

    // Test Round-2 Quotient Fix Contract (`C_slice ⊘ C_passed`): only 1 failing stage survives!
    let engine_files = store.list_large_impl_methods(50)?;
    let sample_engine_file = engine_files
        .iter()
        .find(|(imp, _)| imp.crate_name == "demo-engine")
        .map(|(imp, _)| imp.rel_path.clone())
        .unwrap_or_else(|| "crates/demo-engine/src/lib.rs".to_string());

    let findings = vec![AuditFinding {
        finding_id: "P0-RT-01".into(),
        severity: FindingSeverity::P0,
        stage_id: "stage.demo-engine".into(),
        rel_path: sample_engine_file.clone(),
        symbol_hint: Some("EnginePipeline".into()),
        obligation_id: Some("OBL-RT-ZERO-ALLOC".into()),
        description: "Ensure zero heap allocation on RT callback path".into(),
    }];
    let fix_contract = compile_quotient_fix_contract(&contract, &findings, 2)?;
    assert_eq!(fix_contract.stages.len(), 1);
    assert_eq!(
        fix_contract.stages[0].frame.write_footprint,
        vec![sample_engine_file]
    );
    let fix_capsule = project_push_capsule(
        &fix_contract,
        &fix_contract.stages[0].stage_id,
        &store,
        Some(&dag),
        &[],
        &budgets,
        Some(260),
    )?;
    assert!(fix_capsule.total_lines <= 260);
    Ok(())
}

#[tokio::test]
async fn m1_gate_5_unified_mcp_lens_inline_3l_over_unix_socket() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let sock_dir = short_sock_dir()?;
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");

    fs::create_dir_all(repo.join("crates/a/src"))?;
    fs::create_dir_all(repo.join("crates/b/src"))?;
    fs::create_dir_all(repo.join("held_out_tests"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\", \"crates/b\"]\n",
    )?;
    fs::write(
        repo.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        repo.join("crates/b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\na = { path = \"../a\" }\n",
    )?;
    fs::write(
        repo.join("crates/a/src/lib.rs"),
        r#"
pub struct AudioCore;

impl AudioCore {
    pub fn process(&self, input: i32) -> i32 {
        let noisy_log_1 = 1;
        let noisy_log_2 = 2;
        let noisy_log_3 = 3;
        let _ = (noisy_log_1, noisy_log_2, noisy_log_3);
        let gain = input * 2;
        let clamped = gain.min(100);
        let out = clamped + 1;
        let unused_a = 10;
        let unused_b = 20;
        let _ = (unused_a, unused_b);
        let final_val = out * 3;
        final_val
    }
}
"#,
    )?;
    fs::write(
        repo.join("crates/b/src/lib.rs"),
        r#"
use a::AudioCore;

pub fn invoke_audio(core: &AudioCore, sample: i32) -> i32 {
    let prepared = sample + 5;
    let processed = core.process(prepared);
    processed
}
"#,
    )?;
    fs::write(
        repo.join("held_out_tests/secret.rs"),
        "pub fn secret_oracle_fn() -> bool { true }\n",
    )?;

    let slot_mgr = SlotManager::new(&state)?;
    let slot = slot_mgr.provision_slot("slot-lens", &repo)?;
    let store = StackedFactStore::open_base(&slot.slot_root, state.join("lens.facts.db"))?;
    store.index_workspace()?;
    let otel = OtelTraceWriter::new(state.join("otel.jsonl"))?;

    let token = CapToken::new(
        "tok-lens".into(),
        "run-m1-lens".into(),
        "task-lens".into(),
        RoleKind::Worker,
        ToolName::default_tools_for_role(RoleKind::Worker),
        vec!["crates/a".into(), "crates/b".into()],
        vec!["crates/a".into()],
        vec![DEFAULT_HELD_OUT_PREFIX.into()],
        30,
        64 * 1024,
        60,
        now_epoch_ms() + 300_000,
        None,
    )?;

    let handler = OcapMcpHandler::new(
        token,
        slot,
        None,
        otel,
        SandboxMode::TransactionalAirlock,
        false,
    )
    .with_fact_store(store);
    let server = OcapSocketServer::bind(sock_dir.path().join("lens.sock"), handler)?;
    let client = connect_ocap_client(server.socket_path(), "m1-lens-client").await?;

    // 1. `skeleton` returns nested `AudioCore -> process`.
    let skel_res = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "skeleton",
                "rel_path": "crates/a/src/lib.rs",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let skel_text = format!("{:?}", skel_res.content);
    assert!(skel_text.contains("fn process"));

    // 2. `callers` returns cross-file caller in crates/b with `±3` inline source lines!
    let callers_res = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "callers",
                "query": "AudioCore::process",
                "context_lines": 3,
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let callers_text = format!("{:?}", callers_res.content);
    assert!(callers_text.contains("crates/b/src/lib.rs"));
    assert!(callers_text.contains("core.process(prepared)"));
    assert!(callers_text.contains("stack_graph"));

    // 3. `thin_slice` extracts compact producer slice.
    let slice_res = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "thin_slice",
                "query": "AudioCore::process",
                "depth": 1,
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let slice_text = format!("{:?}", slice_res.content);
    assert!(slice_text.contains("final_val"));

    // 4. Hallucinated symbol returns explicit `no_confident_match`.
    let miss_res = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "symbol",
                "query": "does_not_exist_anywhere_xyz",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    assert!(format!("{:?}", miss_res.content).contains("no_confident_match"));

    // 5. Held-out secret file cannot be read even via `skeleton`.
    let held_out_skel = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "skeleton",
                "rel_path": "held_out_tests/secret.rs",
            }),
        ))
        .await;
    assert!(held_out_skel.is_err());

    let _ = client.cancel().await;
    server.shutdown();
    Ok(())
}
