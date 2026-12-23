use std::fs;
use std::path::Path;
use std::process::Command;

use orca_types::{
    CargoBoundaryRule, FindingSeverity, ForbiddenImportRule, OrcaError, OrcaResult, RadarClass,
    RadarPolicy, TopologyPolicy, TopologyRule, WorkspacePolicy,
};
use orca_verify::{scan_cargo_dag_boundaries, scan_source_with_policy};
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

fn collect_prod_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> OrcaResult<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if path.is_dir() {
            if name_s == "tests" || name_s == "target" {
                continue;
            }
            collect_prod_rs_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[test]
fn v070_p1_gate_1_zero_domain_leakage_and_thin_entrypoint_audit() -> OrcaResult<()> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let crates_dir = repo_root.join("crates");
    let mut prod_files = Vec::new();
    collect_prod_rs_files(&crates_dir, &mut prod_files)?;
    assert!(
        prod_files.len() >= 25,
        "expected >= 25 production .rs files under crates/, got {}",
        prod_files.len()
    );

    // 1. ZERO project-specific crate names or domain hacks in any production source file under `crates/`.
    let forbidden_tokens = [
        "isor_engine",
        "isor_session",
        "isor_plugin_host",
        "isor_plugin_bridge",
        "\"shm_\"",
        "\"shm\"",
        "\"Shm\"",
        "RADAR-SHM-ALIAS",
    ];
    for file in &prod_files {
        let src = fs::read_to_string(file)?;
        // Strip #[cfg(test)] tail for unit tests embedded inside lib.rs files.
        let prod_slice = src.split("#[cfg(test)]").next().unwrap_or(&src);
        for tok in forbidden_tokens {
            assert!(
                !prod_slice.contains(tok),
                "domain leakage token `{tok}` found in production file {}",
                file.display()
            );
        }
    }

    // 2. Thin entrypoint discipline: `crates/orca-kernel/src/main.rs` MUST stay <= 150 lines!
    let main_rs = fs::read_to_string(repo_root.join("crates/orca-kernel/src/main.rs"))?;
    let main_lines = main_rs.lines().count();
    assert!(
        main_lines <= 150,
        "crates/orca-kernel/src/main.rs must be <= 150 lines, got {main_lines}"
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
    let clean_hits = scan_source_with_policy("crates/demo-ui/src/clean.rs", clean_with_traps, &policy);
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
    let ui_hits = scan_source_with_policy("crates/demo-ui/src/bad.rs", buggy_ui, &policy);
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
    let rt_hits = scan_source_with_policy("crates/demo-engine/src/rt/node.rs", buggy_rt, &policy);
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
