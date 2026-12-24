use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_kernel::validate_bot_packs;
use orca_types::{OrcaResult, PackAxiomPolicy, RadarClass, RadarPolicy, WorkspacePolicy};
use orca_verify::scan_source;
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

#[allow(clippy::too_many_arguments)]
fn write_pack(
    packs_root: &Path,
    id: &str,
    role_kind: &str,
    skill_slug: &str,
    allowed_tools: &[&str],
    can_read_held_out: bool,
    soul_lines: usize,
    skill_extra_lines: usize,
) -> OrcaResult<()> {
    let dir = packs_root.join(id);
    let skill_dir = dir.join("skills").join(skill_slug);
    fs::create_dir_all(&skill_dir)?;

    let archetype = match role_kind {
        "coordinator" => "controller",
        "planner" => "reliability_steward",
        "auditor" | "verifier" => "adversarial_verifier",
        _ => "domain_executor",
    };

    let role_json = serde_json::json!({
        "id": id,
        "display_name": format!("Custom Role {id}"),
        "archetype": archetype,
        "role_kind": role_kind,
        "skill_slug": skill_slug,
        "tier_tags": [id],
        "can_read_held_out": can_read_held_out,
        "requires_human_gate": false,
        "allowed_mcp_tools": allowed_tools,
        "cli_subcommands": ["lens", "radar", "schema"]
    });
    fs::write(dir.join("role.json"), serde_json::to_vec_pretty(&role_json)?)?;

    let mut soul = String::new();
    for i in 0..soul_lines.saturating_sub(1) {
        soul.push_str(&format!("# Soul principle line {i} for {id}\n"));
    }
    if soul_lines > 0 {
        soul.push_str(&format!("<!-- orca-kernel:role={id} -->\n"));
    }
    fs::write(dir.join("SOUL.md"), soul)?;

    let mut skill = format!(
        "---\nname: {skill_slug}\ndescription: Custom workflow skill for {id} role.\n---\n# {id} Workflow\n"
    );
    for i in 0..skill_extra_lines {
        skill.push_str(&format!("- Step {i}\n"));
    }
    fs::write(skill_dir.join("SKILL.md"), skill)?;
    Ok(())
}

#[test]
fn v030_gate_1_isor_studio_example_policy_works_externally_while_neutral_default_has_zero_bias()
-> OrcaResult<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| orca_types::OrcaError::Internal("cannot resolve workspace root".into()))?;
    let isor_policy_path = repo_root.join("examples/isor-studio.policy.toml");
    assert!(
        isor_policy_path.is_file(),
        "examples/isor-studio.policy.toml must exist"
    );

    let isor_policy = WorkspacePolicy::load_from_path(&isor_policy_path)?;
    assert_eq!(isor_policy.project_name, "isor-studio");

    // 1. Neutral default radar MUST NOT hardcode `isor-app` 150L limit or `isor_engine::` UI bans!
    let neutral_radar = RadarPolicy::default();
    let mut bloated_main = String::new();
    for i in 0..170 {
        bloated_main.push_str(&format!("// line {i}\n"));
    }
    let neutral_main_hits = scan_source("crates/isor-app/src/main.rs", &bloated_main, &neutral_radar);
    assert!(
        !neutral_main_hits
            .iter()
            .any(|h| h.rule_id == "RADAR-ENTRYPOINT-BLOAT"),
        "neutral kernel MUST NOT hardcode isor-app 150L rule"
    );

    let bad_ui_src = "use cpal::traits::HostTrait;\nuse isor_engine::AudioEngine;\npub fn x() {}\n";
    let neutral_ui_hits = scan_source("crates/isor-mixer-ui/src/rack.rs", bad_ui_src, &neutral_radar);
    assert!(
        !neutral_ui_hits
            .iter()
            .any(|h| h.class == RadarClass::ScopeOrBoundaryBreach),
        "neutral kernel MUST NOT hardcode isor-studio UI import bans"
    );

    // 2. Loading external `examples/isor-studio.policy.toml` activates 100% of isor-studio rules!
    let policy_main_hits = scan_source(
        "crates/isor-app/src/main.rs",
        &bloated_main,
        &isor_policy.radar,
    );
    assert!(
        policy_main_hits
            .iter()
            .any(|h| h.rule_id == "RADAR-ENTRYPOINT-BLOAT")
    );

    let policy_ui_hits = scan_source(
        "crates/isor-mixer-ui/src/rack.rs",
        bad_ui_src,
        &isor_policy.radar,
    );
    assert!(
        policy_ui_hits
            .iter()
            .any(|h| h.rule_id == "RADAR-LAYER-INVERSION")
    );

    // 3. Topology classification via `examples/isor-studio.policy.toml` matches all 4 architectural tiers.
    assert_eq!(
        isor_policy
            .topology
            .classify("isor-mixer-ui", "crates/isor-mixer-ui/src/rack.rs"),
        ("ui".to_string(), "frontend".to_string())
    );
    assert_eq!(
        isor_policy
            .topology
            .classify("isor-protocol", "crates/isor-protocol/src/lib.rs"),
        ("shared".to_string(), "core".to_string())
    );
    assert_eq!(
        isor_policy
            .topology
            .classify("isor-app", "crates/isor-app/src/main.rs"),
        ("glue".to_string(), "core".to_string())
    );
    assert_eq!(
        isor_policy
            .topology
            .classify("isor-engine", "crates/isor-engine/src/lib.rs"),
        ("backend".to_string(), "backend".to_string())
    );

    Ok(())
}

#[test]
fn v030_gate_2_custom_non_isor_repo_policy_works_e2e_via_cli_zero_kernel_changes()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("acme-ml-platform");
    fs::create_dir_all(repo.join("cmd/server"))?;
    fs::create_dir_all(repo.join("web/src"))?;
    fs::create_dir_all(repo.join("ml/src"))?;
    fs::create_dir_all(repo.join(".orca"))?;

    // Write a completely unrelated 3-team Policy-as-Data manifest (auto-discovered at `.orca/policy.toml`!).
    let custom_policy = r#"
schema_version = 2
project_name = "acme-ml-platform"

[topology]
default_tier = "services"
default_owner = "team-api"
held_out_prefixes = ["private_evals"]

[[topology.rules]]
crate_patterns = []
path_patterns = ["web/**"]
tier_tag = "web-client"
owner_role = "team-web"

[[topology.rules]]
crate_patterns = []
path_patterns = ["ml/**"]
tier_tag = "ml-pipeline"
owner_role = "team-ml"

[radar]
critical_rt_paths = ["ml/rt/**"]
check_prod_panics = true
check_hardcoded_secrets = true
check_wildcard_arms = true

[[radar.entrypoint_limits]]
path_pattern = "cmd/server/main.rs"
max_lines = 80
severity = "p1"
reason = "HTTP server entrypoint must stay <= 80 lines"

[[radar.forbidden_imports]]
rule_id = "RADAR-WEB-NO-SQLX"
path_patterns = ["web/**"]
forbidden_prefixes = ["sqlx::"]
severity = "p0"
reason = "web client layer cannot import sqlx directly"

[budgets]
model_context_tokens = 128000
capsule_soft_lines = 300
audit_shard_diff_lines = 900
audit_shard_rendered_lines = 1100

[pack_axioms]
enforce_clark_wilson_sod = true
enforce_oracle_secrecy = true
required_roles = ["team-api", "team-ml", "team-review"]
soul_advisory_lines = 40
skill_advisory_lines = 70
"#;
    fs::write(repo.join(".orca/policy.toml"), custom_policy)?;

    // Initialize git repo + base commit.
    run_git(&repo, &["init", "-q"])?;
    run_git(&repo, &["config", "user.email", "test@acme.dev"])?;
    run_git(&repo, &["config", "user.name", "Acme Bot"])?;
    fs::write(repo.join("cmd/server/main.rs"), "fn main() {}\n")?;
    fs::write(repo.join("web/src/client.rs"), "pub fn init() {}\n")?;
    fs::write(repo.join("ml/src/infer.rs"), "pub fn score() -> f32 { 0.5 }\n")?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    // Introduce violations of the CUSTOM policy (95-line server main.rs > 80L + `use sqlx::Pool;` in `web/src/client.rs`).
    let mut big_server_main = String::from("fn main() {\n");
    for i in 0..95 {
        big_server_main.push_str(&format!("    let _step_{i} = {i};\n"));
    }
    big_server_main.push_str("}\n");
    fs::write(repo.join("cmd/server/main.rs"), big_server_main)?;
    fs::write(
        repo.join("web/src/client.rs"),
        "use sqlx::PgPool;\npub fn bad_web_query() {}\n",
    )?;
    fs::write(
        repo.join("ml/src/infer.rs"),
        "pub fn score(x: f32) -> f32 { x * 2.0 }\n",
    )?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "feature"])?;
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    // 1. CLI `schema policy --example` succeeds and emits Draft 2020-12 schema + example.
    let (ok, schema_out, err) = run_orca(&["schema", "policy", "--example"])?;
    assert!(ok, "schema policy failed: {err}");
    let schema_json: serde_json::Value = serde_json::from_str(&schema_out)?;
    assert_eq!(schema_json["kind"], "policy");
    assert!(schema_json["schema"]["properties"]["topology"].is_object());
    assert!(schema_json["example"]["radar"]["forbidden_imports"].is_array());

    // 2. CLI `policy init` scaffolds rust-multi-tier preset cleanly.
    let scaffold_path = tmp.path().join("generated.policy.toml");
    let (ok, init_out, err) = run_orca(&[
        "policy",
        "init",
        "--repo",
        &repo.display().to_string(),
        "--preset",
        "rust-multi-tier",
        "--project-name",
        "demo-workspace",
        "--out",
        &scaffold_path.display().to_string(),
    ])?;
    assert!(ok, "policy init failed: {err}");
    let init_json: serde_json::Value = serde_json::from_str(&init_out)?;
    assert_eq!(init_json["project_name"], "demo-workspace");
    let reloaded = WorkspacePolicy::load_from_path(&scaffold_path)?;
    assert_eq!(reloaded.project_name, "demo-workspace");

    // 3. CLI `radar` auto-discovers `<repo>/.orca/policy.toml` and catches BOTH custom rules!
    let (ok, radar_out, err) = run_orca(&[
        "radar",
        "--repo",
        &repo.display().to_string(),
        "--paths",
        "cmd/server/main.rs,web/src/client.rs",
    ])?;
    assert!(ok, "radar failed: {err}");
    let radar_hits: serde_json::Value = serde_json::from_str(&radar_out)?;
    let hits_arr = radar_hits
        .as_array()
        .ok_or_else(|| orca_types::OrcaError::Validation("expected radar JSON array".into()))?;
    assert!(
        hits_arr
            .iter()
            .any(|h| h["rule_id"] == "RADAR-ENTRYPOINT-BLOAT"),
        "expected custom 80L entrypoint bloat hit, got: {radar_out}"
    );
    assert!(
        hits_arr
            .iter()
            .any(|h| h["rule_id"] == "RADAR-WEB-NO-SQLX"),
        "expected custom sqlx forbidden import hit, got: {radar_out}"
    );

    // 4. CLI `audit-shard` auto-discovers `<repo>/.orca/policy.toml` and routes shards to `team-web`, `team-ml`, `team-api`!
    let shard_dir = tmp.path().join("shards");
    let (ok, shard_out, err) = run_orca(&[
        "audit-shard",
        "--repo",
        &repo.display().to_string(),
        "--base",
        &base_sha,
        "--head",
        &head_sha,
        "--out-dir",
        &shard_dir.display().to_string(),
    ])?;
    assert!(ok, "audit-shard failed: {err}");
    let shard_summary: serde_json::Value = serde_json::from_str(&shard_out)?;
    let breakdown = &shard_summary["owner_role_breakdown"];
    assert_eq!(breakdown["team-web"], 1);
    assert_eq!(breakdown["team-ml"], 1);
    assert_eq!(breakdown["team-api"], 1);
    assert_eq!(breakdown["seam"], 1);

    Ok(())
}

#[test]
fn v030_gate_3_structural_bot_pack_axioms_support_arbitrary_3_bot_topology_and_soft_advisories()
-> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let packs_dir = tmp.path().join("custom-3-bot-packs");
    let live_cmds: BTreeSet<String> = ["lens", "radar", "schema"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let default_axioms = PackAxiomPolicy::default();

    // Build a valid 3-bot custom topology (`team-api`, `team-ml`, `team-review`) with ZERO hardcoded 6-bot names!
    // Intentionally give `team-api` a 55-line SOUL.md (> 40L advisory) to prove soft advisory telemetry does NOT hard-block!
    write_pack(
        &packs_dir,
        "team-api",
        "worker",
        "api-worker-flow",
        &["lens", "edit_in_frame", "verify"],
        false,
        55,
        10,
    )?;
    write_pack(
        &packs_dir,
        "team-ml",
        "worker",
        "ml-worker-flow",
        &["lens", "edit_in_frame", "verify"],
        false,
        15,
        85,
    )?;
    write_pack(
        &packs_dir,
        "team-review",
        "auditor",
        "review-audit-flow",
        &["lens", "verify", "admit"],
        true,
        20,
        20,
    )?;

    // 1. Neutral validation accepts the 3-bot custom roster AND records soft advisories instead of rejecting 55L SOUL / 85L SKILL!
    let report = validate_bot_packs(&packs_dir, &live_cmds, &default_axioms)?;
    assert_eq!(report.total_packs, 3);
    assert!(
        report.advisories.len() >= 2,
        "expected soft advisories for >40L SOUL and >70L SKILL, got {:?}",
        report.advisories
    );

    // 2. Policy with matching `required_roles` passes; missing required role fails cleanly.
    let mut axioms = PackAxiomPolicy {
        required_roles: vec![
            "team-api".to_string(),
            "team-ml".to_string(),
            "team-review".to_string(),
        ],
        ..Default::default()
    };
    assert!(validate_bot_packs(&packs_dir, &live_cmds, &axioms).is_ok());

    axioms.required_roles.push("team-missing".to_string());
    assert!(validate_bot_packs(&packs_dir, &live_cmds, &axioms).is_err());

    // 3. Clark-Wilson Separation of Duties violation: mutator (`EditInFrame`) holding `Admit` MUST fail regardless of pack name!
    let sod_dir = tmp.path().join("bad-sod");
    write_pack(
        &sod_dir,
        "superbot",
        "worker",
        "super-flow",
        &["lens", "edit_in_frame", "admit"],
        false,
        10,
        10,
    )?;
    let sod_err = validate_bot_packs(&sod_dir, &live_cmds, &default_axioms);
    assert!(sod_err.is_err(), "Clark-Wilson SoD must reject EditInFrame + Admit");

    // 4. Oracle Secrecy violation: mutator (`EditInFrame`) holding `can_read_held_out = true` MUST fail regardless of pack name!
    let secrecy_dir = tmp.path().join("bad-secrecy");
    write_pack(
        &secrecy_dir,
        "leakybot",
        "worker",
        "leaky-flow",
        &["lens", "edit_in_frame"],
        true,
        10,
        10,
    )?;
    let secrecy_err = validate_bot_packs(&secrecy_dir, &live_cmds, &default_axioms);
    assert!(
        secrecy_err.is_err(),
        "Oracle Secrecy must reject EditInFrame + can_read_held_out"
    );

    // 5. CLI `validate-packs` works directly on the 3-bot custom directory!
    let (ok, cli_out, err) = run_orca(&[
        "validate-packs",
        "--dir",
        &packs_dir.display().to_string(),
    ])?;
    assert!(ok, "CLI validate-packs on 3-bot custom dir failed: {err}");
    let cli_json: serde_json::Value = serde_json::from_str(&cli_out)?;
    assert_eq!(cli_json["total_packs"], 3);

    Ok(())
}
