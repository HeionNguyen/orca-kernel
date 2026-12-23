use std::fs;
use std::path::Path;
use std::process::Command;

use orca_types::{
    CargoBoundaryRule, FindingSeverity, ForbiddenImportRule, OrcaError, OrcaResult, RadarClass,
    RadarPolicy, TopologyPolicy, TopologyRule, WorkspacePolicy,
};
use orca_verify::{scan_cargo_dag_boundaries, scan_source};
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

fn collect_files_recursive(
    dir: &Path,
    skip_dirs: &[&str],
    ext_filter: Option<&str>,
    out: &mut Vec<std::path::PathBuf>,
) -> OrcaResult<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if path.is_dir() {
            if skip_dirs.contains(&name_s.as_ref()) {
                continue;
            }
            collect_files_recursive(&path, skip_dirs, ext_filter, out)?;
        } else if ext_filter.is_none_or(|ext| path.extension().is_some_and(|e| e == ext)) {
            out.push(path);
        }
    }
    Ok(())
}

/// Checks for whole-word ASCII identifier token occurrences (e.g. `M0`..`M3`) without flagging `Sha256` or `Miri`.
fn contains_word_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let tlen = token.len();
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find(token) {
        let idx = offset + rel;
        let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'_';
        let right_idx = idx + tlen;
        let right_ok = right_idx >= bytes.len()
            || (!bytes[right_idx].is_ascii_alphanumeric() && bytes[right_idx] != b'_');
        if left_ok && right_ok {
            return true;
        }
        offset = idx + tlen;
    }
    false
}

#[test]
fn v070_p1_gate_1_zero_domain_leakage_and_thin_entrypoint_audit() -> OrcaResult<()> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let crates_dir = repo_root.join("crates");
    let mut src_files = Vec::new();
    collect_files_recursive(&crates_dir, &["tests", "target"], Some("rs"), &mut src_files)?;
    assert!(
        src_files.len() >= 40,
        "expected >= 40 source .rs files under crates/*/src/, got {}",
        src_files.len()
    );

    let bot_packs_dir = repo_root.join("bot-packs");
    let mut pack_files = Vec::new();
    collect_files_recursive(&bot_packs_dir, &[], None, &mut pack_files)?;
    assert!(
        pack_files.len() >= 24,
        "expected >= 24 bot-pack files under bot-packs/, got {}",
        pack_files.len()
    );

    // 1. ZERO project-specific crate names, audio/UI framework tokens, or legacy shims anywhere
    //    inside `crates/*/src/**` (INCLUDING embedded #[cfg(test)] blocks!) and `bot-packs/**`.
    let forbidden_substrings = [
        "isor_",
        "isor-",
        "gpui",
        "cpal",
        "midir",
        "clack_host",
        "vst3",
        "rtrb",
        "rust-desktop-audio",
        "Orca NextGen",
        ".orca-nextgen-state",
        "orca-nextgen-state",
        "slice10",
        "slice11",
        "Slice 10",
        "Slice 11",
        "\"shm_\"",
        "\"shm\"",
        "\"Shm\"",
        "RADAR-SHM-ALIAS",
        "v0.2.0",
        "v0.3.0",
        "v0.4.0",
        "v0.5.0",
        "v0.6.0",
        "v0.7.0",
    ];
    let forbidden_milestone_words = ["M0", "M1", "M2", "M3"];

    for file in src_files.iter().chain(pack_files.iter()) {
        let content = fs::read_to_string(file)?;
        for tok in forbidden_substrings {
            assert!(
                !content.contains(tok),
                "forbidden token `{tok}` found in {}",
                file.display()
            );
        }
        for word in forbidden_milestone_words {
            assert!(
                !contains_word_token(&content, word),
                "forbidden milestone tag `{word}` found in {}",
                file.display()
            );
        }
    }

    // 2. Thin entrypoint & dead-code dissolution invariants.
    let main_rs = fs::read_to_string(repo_root.join("crates/orca-kernel/src/main.rs"))?;
    let main_lines = main_rs.lines().count();
    assert!(
        main_lines <= 150,
        "crates/orca-kernel/src/main.rs must be <= 150 lines, got {main_lines}"
    );
    assert!(
        !repo_root.join("crates/orca-kernel/src/cli_ops.rs").exists(),
        "monolithic cli_ops.rs must remain dissolved into crates/orca-kernel/src/cli/"
    );
    assert!(
        !repo_root.join("crates/orca-types/src/fact_store.rs").exists(),
        "dead fact_store.rs must remain purged from orca-types"
    );

    // 3. Orthogonal `orca-kernel policy init` & `orca-kernel policy schema --example` work cleanly with zero leakage.
    let tmp = TempDir::new()?;
    let out_policy = tmp.path().join("starter.policy.toml");
    let (ok, init_out, err) = run_orca(&[
        "policy",
        "init",
        "--repo",
        &tmp.path().display().to_string(),
        "--preset",
        "rust-multi-tier",
        "--project-name",
        "clean-rust-workspace",
        "--out",
        &out_policy.display().to_string(),
    ])?;
    assert!(ok, "policy init failed: {err}");
    assert!(!init_out.contains("isor_"));
    let toml_text = fs::read_to_string(&out_policy)?;
    assert!(!toml_text.contains("isor_"));
    let reloaded = WorkspacePolicy::load_from_path(&out_policy)?;
    assert_eq!(reloaded.project_name, "clean-rust-workspace");
    assert!(
        reloaded.radar.cargo_boundaries.len() >= 2,
        "rust-multi-tier starter must declare generic Cargo DAG tier boundaries"
    );

    let (ok, schema_out, err) = run_orca(&["policy", "schema", "--example"])?;
    assert!(ok, "policy schema --example failed: {err}");
    assert!(!schema_out.contains("isor_"));
    let schema_json: serde_json::Value = serde_json::from_str(&schema_out)?;
    assert_eq!(schema_json["kind"], "policy");
    assert!(schema_json["example"]["radar"]["cargo_boundaries"].is_array());

    Ok(())
}

#[test]
fn v070_p1_gate_2_ra_ap_syntax_cst_radar_zero_false_positives_and_exact_hits() -> OrcaResult<()> {
    let policy = RadarPolicy {
        critical_rt_paths: vec!["**/src/rt/**".to_string()],
        entrypoint_limits: Vec::new(),
        forbidden_imports: vec![ForbiddenImportRule {
            rule_id: "RADAR-LAYER-INVERSION".to_string(),
            path_patterns: vec!["crates/demo-ui/**".to_string()],
            forbidden_prefixes: vec!["cpal::".to_string(), "rusqlite::".to_string()],
            severity: FindingSeverity::P0,
            reason: "UI layer cannot import audio/DB crates".to_string(),
            provenance: Some("test-spec".to_string()),
        }],
        cargo_boundaries: Vec::new(),
        check_prod_panics: true,
        check_hardcoded_secrets: true,
        check_wildcard_arms: true,
    };

    // 1. Clean production file where panic/import/wildcard strings appear ONLY inside string literals,
    // raw strings, comments, and #[cfg(test)] -> MUST yield ZERO false positives!
    let clean_with_traps = r##"
// Never call .unwrap() or panic!("boom") or use cpal::Device here!
/* Block comment: todo!() unimplemented!() _ => use rusqlite::Connection; */
pub fn describe_rules() -> &'static str {
    let a = "forbidden: x.unwrap(), y.expect(\"msg\"), panic!(\"x\"), _ => 0";
    let b = r#"use cpal::traits::HostTrait; std::ptr::write_bytes(p, 0, 1);"#;
    let _unused = (a, b);
    "clean"
}

pub fn exhaustive(flag: bool) -> u32 {
    match flag {
        true => 1,
        false => 0,
    }
}

#[cfg(test)]
mod tests {
    use cpal::Device;

    #[test]
    fn unit_tests_may_unwrap() {
        let v = Some(42).unwrap();
        let _ = (v, std::any::type_name::<Device>());
    }
}
"##;
    let clean_hits = scan_source("crates/demo-ui/src/clean.rs", clean_with_traps, &policy);
    assert!(
        clean_hits.is_empty(),
        "CST radar produced false positives on strings/comments/cfg(test): {clean_hits:?}"
    );

    // 2. Real production violations — including multi-line grouped `use` tree — MUST all be caught!
    let buggy_ui = r#"
use cpal::{
    traits::HostTrait,
    Device,
};

pub fn bad_ui(opt: Option<u32>, code: u8) -> u32 {
    let v = opt.unwrap();
    if v == 0 {
        panic!("bad state");
    }
    match code {
        1 => v,
        _ => 0,
    }
}
"#;
    let ui_hits = scan_source("crates/demo-ui/src/bad.rs", buggy_ui, &policy);
    assert!(
        ui_hits.iter().any(|h| h.rule_id == "RADAR-LAYER-INVERSION"),
        "expected multi-line grouped `use cpal::{{...}}` hit, got: {ui_hits:?}"
    );
    assert!(
        ui_hits
            .iter()
            .filter(|h| h.rule_id == "RADAR-PROD-PANIC")
            .count()
            == 2,
        "expected exactly 2 prod panic hits (.unwrap and panic!), got: {ui_hits:?}"
    );
    assert!(
        ui_hits.iter().any(|h| h.rule_id == "RADAR-WILDCARD-ARM"),
        "expected CST wildcard match arm hit, got: {ui_hits:?}"
    );

    // 3. RT critical path: unsafe raw zeroing, raw &mut * deref, and blocking Mutex caught cleanly without any "shm" string!
    let buggy_rt = r#"
pub fn rt_tick(ptr: *mut u8, lock: &std::sync::Mutex<u32>) {
    let _g = std::sync::Mutex::lock(lock);
    unsafe {
        let _ref = &mut *ptr;
        std::ptr::write_bytes(ptr, 0, 1);
    }
}
"#;
    let rt_hits = scan_source("crates/demo-engine/src/rt/node.rs", buggy_rt, &policy);
    assert!(rt_hits.iter().any(|h| h.rule_id == "RADAR-RT-ALLOC-OR-BLOCK"));
    assert!(rt_hits.iter().any(|h| h.rule_id == "RADAR-UNSAFE-MUT-ALIAS"));
    assert!(rt_hits.iter().any(|h| h.rule_id == "RADAR-UNSAFE-ZERO"));

    Ok(())
}

#[test]
fn v070_p1_gate_3_cargo_dag_boundary_verifier_catches_manifest_inversions_without_use_lines()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("rust-ws");
    fs::create_dir_all(repo.join(".orca"))?;
    fs::create_dir_all(repo.join("crates/demo-proto/src"))?;
    fs::create_dir_all(repo.join("crates/demo-engine/src"))?;
    fs::create_dir_all(repo.join("crates/demo-ui/src"))?;

    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\n  \"crates/demo-proto\",\n  \"crates/demo-engine\",\n  \"crates/demo-ui\",\n]\n",
    )?;
    fs::write(
        repo.join("crates/demo-proto/Cargo.toml"),
        "[package]\nname = \"demo-proto\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/demo-proto/src/lib.rs"),
        "pub struct SharedMsg { pub id: u64 }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/Cargo.toml"),
        "[package]\nname = \"demo-engine\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-engine/src/lib.rs"),
        "pub fn run(m: &demo_proto::SharedMsg) -> u64 { m.id }\n",
    )?;
    fs::write(
        repo.join("crates/demo-ui/Cargo.toml"),
        "[package]\nname = \"demo-ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-ui/src/lib.rs"),
        "pub fn view(m: &demo_proto::SharedMsg) -> u64 { m.id }\n",
    )?;

    // Policy declares a Cargo DAG boundary rule forbidding `ui` from depending on `backend` tier.
    let policy = WorkspacePolicy {
        schema_version: 2,
        project_name: "demo-ws".to_string(),
        topology: TopologyPolicy {
            default_tier: "backend".to_string(),
            default_owner: "backend".to_string(),
            rules: vec![
                TopologyRule {
                    crate_patterns: vec!["*-proto".to_string()],
                    path_patterns: vec!["crates/*-proto/**".to_string()],
                    tier_tag: "shared".to_string(),
                    owner_role: "core".to_string(),
                    provenance: Some("ARCHITECTURE.md".to_string()),
                },
                TopologyRule {
                    crate_patterns: vec!["*-ui".to_string()],
                    path_patterns: vec!["crates/*-ui/**".to_string()],
                    tier_tag: "ui".to_string(),
                    owner_role: "frontend".to_string(),
                    provenance: Some("ARCHITECTURE.md".to_string()),
                },
            ],
            held_out_prefixes: vec!["held_out_tests".to_string()],
        },
        radar: RadarPolicy {
            cargo_boundaries: vec![CargoBoundaryRule {
                rule_id: "RADAR-DAG-UI-NO-BACKEND".to_string(),
                from_tiers: vec!["ui".to_string()],
                forbidden_crates: vec!["rusqlite".to_string()],
                forbidden_tiers: vec!["backend".to_string()],
                severity: FindingSeverity::P0,
                reason: "UI tier must not depend on backend crates".to_string(),
                provenance: Some("ARCHITECTURE.md".to_string()),
            }],
            ..RadarPolicy::default()
        },
        ..WorkspacePolicy::neutral_default()
    };
    fs::write(repo.join(".orca/policy.toml"), policy.to_toml_string()?)?;

    // 1. Clean Cargo workspace: `orca-kernel radar --repo <repo>` (even with NO --paths) returns 0 hits!
    let repo_s = repo.display().to_string();
    let (ok, out_clean, err) = run_orca(&["radar", "--repo", &repo_s])?;
    assert!(ok, "clean radar failed: {err}");
    let clean_arr: serde_json::Value = serde_json::from_str(&out_clean)?;
    assert_eq!(clean_arr.as_array().map(Vec::len), Some(0));

    // 2. Inject `demo-engine` into `crates/demo-ui/Cargo.toml` WITHOUT writing any `use demo_engine` in .rs!
    fs::write(
        repo.join("crates/demo-ui/Cargo.toml"),
        "[package]\nname = \"demo-ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\ndemo-engine = { path = \"../demo-engine\" }\n",
    )?;
    let (ok, out_bad, err) = run_orca(&["radar", "--repo", &repo_s])?;
    assert!(ok, "radar execution failed: {err}");
    let bad_arr: serde_json::Value = serde_json::from_str(&out_bad)?;
    let hits = bad_arr.as_array().ok_or_else(|| {
        OrcaError::Internal("expected JSON array from radar".to_string())
    })?;
    assert!(
        hits.iter().any(|h| {
            h["rule_id"] == "RADAR-DAG-UI-NO-BACKEND"
                && h["severity"] == "p0"
                && h["rel_path"] == "crates/demo-ui/Cargo.toml"
        }),
        "expected Cargo DAG boundary P0 hit on crates/demo-ui/Cargo.toml, got: {hits:?}"
    );

    // 3. Also verify direct library call `scan_cargo_dag_boundaries` catches forbidden external crates (`rusqlite`)!
    let dag = orca_intel::WorkspaceDag::load_from_cargo_metadata(&repo)?;
    let lib_hits = scan_cargo_dag_boundaries(&dag, &policy);
    assert!(lib_hits
        .iter()
        .any(|h| h.class == RadarClass::ScopeOrBoundaryBreach && h.rule_id == "RADAR-DAG-UI-NO-BACKEND"));

    Ok(())
}

#[tokio::test]
async fn v070_p1_gate_4_live_mcp_lens_body_and_range_parity_with_ocap_guard() -> OrcaResult<()> {
    use orca_intel::StackedFactStore;
    use orca_kernel::{OcapMcpHandler, OcapSocketServer, OtelTraceWriter, connect_ocap_client};
    use orca_substrate::{SandboxMode, SlotManager};
    use orca_types::{CapToken, DEFAULT_HELD_OUT_PREFIX, RoleKind, ToolName, now_epoch_ms};
    use rmcp::model::CallToolRequestParams;

    fn mcp_req(name: &'static str, val: serde_json::Value) -> CallToolRequestParams {
        let req = CallToolRequestParams::new(name);
        match val {
            serde_json::Value::Object(map) => req.with_arguments(map),
            _ => req,
        }
    }

    let tmp = TempDir::new()?;
    let sock_dir = tempfile::Builder::new().prefix("p5-").tempdir_in("/tmp")?;
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");

    fs::create_dir_all(repo.join("crates/core-lib/src"))?;
    fs::create_dir_all(repo.join("held_out_tests"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/core-lib\"]\n",
    )?;
    fs::write(
        repo.join("crates/core-lib/Cargo.toml"),
        "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        repo.join("crates/core-lib/src/lib.rs"),
        "pub struct SignalRouter;\n\nimpl SignalRouter {\n    pub fn route_sample(&self, val: i32) -> i32 {\n        let amplified = val.saturating_mul(3);\n        amplified.saturating_add(7)\n    }\n}\n",
    )?;
    fs::write(
        repo.join("held_out_tests/hidden_oracle.rs"),
        "pub const SECRET_VECTOR: i32 = 1337;\n",
    )?;

    let slot_mgr = SlotManager::new(&state)?;
    let slot = slot_mgr.provision_slot("slot-mcp-lens", &repo)?;
    let store = StackedFactStore::open_base(&slot.slot_root, state.join("base.facts.db"))?;
    store.index_workspace()?;
    let otel = OtelTraceWriter::new(state.join("otel.jsonl"))?;

    let token = CapToken::new(
        "tok-mcp-lens".into(),
        "run-mcp-lens".into(),
        "task-mcp-lens".into(),
        RoleKind::Worker,
        ToolName::default_tools_for_role(RoleKind::Worker),
        vec!["crates/core-lib".into()],
        vec!["crates/core-lib".into()],
        vec![DEFAULT_HELD_OUT_PREFIX.into()],
        25,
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
    let client = connect_ocap_client(server.socket_path(), "p5-lens-client").await?;

    // 1. Live MCP `lens` mode="body" returns exact method implementation!
    let body_res = client
        .call_tool(mcp_req(
            "lens",
            serde_json::json!({
                "mode": "body",
                "query": "SignalRouter::route_sample",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let body_text = format!("{:?}", body_res.content);
    assert!(
        body_text.contains("saturating_mul(3)") && body_text.contains("saturating_add(7)"),
        "MCP lens mode=body did not return method body: {body_text}"
    );

    // 2. Live MCP `lens` mode="range" returns exact numbered line range!
    let range_res = client
        .call_tool(mcp_req(
            "lens",
            serde_json::json!({
                "mode": "range",
                "query": "crates/core-lib/src/lib.rs:3-7",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let range_text = format!("{:?}", range_res.content);
    assert!(
        range_text.contains("impl SignalRouter") && range_text.contains("route_sample"),
        "MCP lens mode=range did not return expected lines: {range_text}"
    );

    // 3. OCap Oracle Secrecy: MCP `lens` mode="range" MUST reject `held_out_tests` paths!
    let held_out_res = client
        .call_tool(mcp_req(
            "lens",
            serde_json::json!({
                "mode": "range",
                "query": "held_out_tests/hidden_oracle.rs:1-5",
            }),
        ))
        .await;
    assert!(
        held_out_res.is_err(),
        "MCP lens mode=range MUST reject held_out_tests path via ContextualGuard"
    );

    let _ = client.cancel().await;
    server.shutdown();
    Ok(())
}

#[test]
fn v070_p1_gate_5_otel_capsule_span_enforces_policy_budgets_not_hardcoded_400l() -> OrcaResult<()> {
    use orca_kernel::OtelTraceWriter;
    use orca_types::OtelSpan;

    let tmp = TempDir::new()?;
    let trace_path = tmp.path().join("otel.jsonl");
    let otel = OtelTraceWriter::new(&trace_path)?;

    // 1. 450 lines is ABOVE legacy 400L constant, but WITHIN policy max_lines_budget=600 -> truncated MUST be false!
    otel.record_capsule_span("run-pol", "t1", "stage.a", 450, 600, 1_800, 6_000, 0)?;
    // 2. 650 lines EXCEEDS policy max_lines_budget=600 -> truncated MUST be true!
    otel.record_capsule_span("run-pol", "t2", "stage.b", 650, 600, 2_500, 6_000, 1)?;
    // 3. 200 lines within line budget, but 7000 tokens EXCEEDS token_budget=6000 -> truncated MUST be true!
    otel.record_capsule_span("run-pol", "t3", "stage.c", 200, 600, 7_000, 6_000, 0)?;

    let raw = fs::read_to_string(&trace_path)?;
    let spans: Vec<OtelSpan> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(spans.len(), 3);

    assert!(spans[0].status_ok);
    assert_eq!(
        spans[0].attributes.get("orca.capsule.truncated").map(String::as_str),
        Some("false")
    );
    assert_eq!(
        spans[0].attributes.get("orca.capsule.line_budget").map(String::as_str),
        Some("600")
    );

    assert!(!spans[1].status_ok);
    assert_eq!(
        spans[1].attributes.get("orca.capsule.truncated").map(String::as_str),
        Some("true")
    );

    assert!(!spans[2].status_ok);
    assert_eq!(
        spans[2].attributes.get("orca.capsule.truncated").map(String::as_str),
        Some("true")
    );

    Ok(())
}
