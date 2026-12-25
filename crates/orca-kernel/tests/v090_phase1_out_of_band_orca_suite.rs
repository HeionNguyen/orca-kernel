use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use orca_kernel::{
    DoctorCheckStatus, DoctorOptions, ExecutionRuntimeAdapter, ExternalBotInfo, ExternalMcpInfo,
    HumanGateCardReceipt, HumanGateCardRequest, RuntimeHealthReport, has_policy_shadow_backup,
    repo_policy_cache_dir, run_doctor_with_adapter,
};
use orca_substrate::TreeSnapshot;
use orca_types::{
    DEFAULT_REPO_CANONICAL_MD, DEFAULT_REPO_POLICY_LOCK, DEFAULT_REPO_POLICY_TOML,
    DEFAULT_REPO_SPEC_IR_TOML, OrcaError, OrcaResult, WorkspacePolicy,
    ensure_git_info_exclude_orca, resolve_git_common_dir, resolve_main_repo_root,
};
use tempfile::TempDir;

fn orca_kernel_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn git_cmd(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(OrcaError::Io(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn create_multi_crate_git_repo(repo: &Path) -> OrcaResult<String> {
    fs::create_dir_all(repo.join("crates/core-lib/src"))?;
    fs::create_dir_all(repo.join("crates/app-bin/src"))?;

    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core-lib\", \"crates/app-bin\"]\n",
    )?;
    fs::write(
        repo.join("crates/core-lib/Cargo.toml"),
        "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/app-bin/Cargo.toml"),
        "[package]\nname = \"app-bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/core-lib/src/lib.rs"),
        "pub fn value() -> u32 { 7 }\n",
    )?;
    fs::write(
        repo.join("crates/app-bin/src/main.rs"),
        "fn main() {}\n",
    )?;
    fs::write(repo.join(".gitignore"), "target/\n")?;

    git_cmd(repo, &["init", "-b", "main"])?;
    git_cmd(repo, &["config", "user.email", "phase1@orca-kernel.local"])?;
    git_cmd(repo, &["config", "user.name", "Orca Phase1 Test"])?;
    git_cmd(repo, &["add", "."])?;
    git_cmd(repo, &["commit", "-m", "initial multi-crate repo"])?;
    git_cmd(repo, &["rev-parse", "HEAD"])
}

fn add_worktree(main_repo: &Path, wt_dir: &Path, branch: &str, base_sha: &str) -> OrcaResult<()> {
    git_cmd(
        main_repo,
        &[
            "worktree",
            "add",
            "-b",
            branch,
            &wt_dir.to_string_lossy(),
            base_sha,
        ],
    )?;
    Ok(())
}

struct HealthyMockAdapter;

impl ExecutionRuntimeAdapter for HealthyMockAdapter {
    fn runtime_kind(&self) -> &'static str {
        "mock-orca"
    }

    fn probe_health(&self) -> OrcaResult<RuntimeHealthReport> {
        Ok(RuntimeHealthReport {
            runtime_kind: "mock-orca".to_string(),
            available: true,
            binary_path: Some("/mock/orca".to_string()),
            version: Some("1.4.322-mock".to_string()),
            detail: "reachable".to_string(),
        })
    }

    fn list_bots(&self) -> OrcaResult<Vec<ExternalBotInfo>> {
        Ok(Vec::new())
    }

    fn list_host_mcp_servers(&self) -> OrcaResult<Vec<ExternalMcpInfo>> {
        Ok(vec![ExternalMcpInfo {
            id: Some("srv-mock".to_string()),
            name: "orca-kernel".to_string(),
            command: Some("/mock/orca-kernel".to_string()),
            args: vec!["serve-mcp".to_string(), "--auto-discover".to_string()],
            transport: Some("command".to_string()),
            shared_process: Some(false),
            enabled: Some(true),
            enabled_for_new_workspaces: Some(true),
            agents_off: Vec::new(),
        }])
    }

    fn publish_human_gate(&self, req: &HumanGateCardRequest) -> OrcaResult<HumanGateCardReceipt> {
        Ok(HumanGateCardReceipt {
            runtime_kind: "mock-orca".to_string(),
            item_id: req.item_id.clone(),
            status: "needs-you".to_string(),
            question: req.question.clone(),
            options: req.options.clone(),
            stdout: String::new(),
        })
    }
}

fn doctor_repo_hygiene_check(repo: &Path) -> OrcaResult<orca_kernel::DoctorCheckResult> {
    let tmp = TempDir::new()?;
    let opts = DoctorOptions {
        kernel_home: tmp.path().join("kernel"),
        orca_bots_dir: tmp.path().join("bots"),
        worker_skill_dir: tmp.path().join("skill"),
        repo_root: Some(repo.to_path_buf()),
        orca_bin: None,
        orca_user_data_dir: None,
        orca_timeout_secs: 5,
        live_cli_subcommands: BTreeSet::new(),
    };
    let report = run_doctor_with_adapter(&opts, &HealthyMockAdapter)?;
    report
        .checks
        .into_iter()
        .find(|c| c.id == "repo_hygiene")
        .ok_or_else(|| OrcaError::Internal("missing repo_hygiene doctor check".to_string()))
}

#[test]
fn phase1_tree_snapshot_ignores_entire_orca_dir_matching_main_and_worktree() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let wt_a = tmp.path().join("wt-a");
    let base_sha = create_multi_crate_git_repo(&main_repo)?;
    add_worktree(&main_repo, &wt_a, "worker-p1-snap", &base_sha)?;

    // Populate rich out-of-band `.orca/` artifacts in `main_repo` AND a lease file in `wt_a`.
    fs::create_dir_all(main_repo.join(".orca/state"))?;
    fs::write(main_repo.join(DEFAULT_REPO_SPEC_IR_TOML), "schema_version = 1\n")?;
    fs::write(
        main_repo.join(DEFAULT_REPO_POLICY_TOML),
        WorkspacePolicy::rust_multi_tier_starter("snap-demo").to_toml_string()?,
    )?;
    fs::write(main_repo.join(DEFAULT_REPO_POLICY_LOCK), "{}\n")?;
    fs::write(main_repo.join(DEFAULT_REPO_CANONICAL_MD), "# Canonical\n")?;
    fs::write(main_repo.join(".orca/state/kernel.sqlite"), "sqlite-bytes")?;

    fs::create_dir_all(wt_a.join(".orca"))?;
    fs::write(wt_a.join(".orca/stage-lease.json"), "{\"lease\":\"ok\"}\n")?;

    let main_snap = TreeSnapshot::capture(&main_repo)?;
    let wt_snap = TreeSnapshot::capture(&wt_a)?;

    assert_eq!(
        main_snap.tree_hash(),
        wt_snap.tree_hash(),
        "main_repo and linked worktree MUST share identical content-addressed TreeSnapshot hash despite divergent .orca/ artifacts"
    );
    assert!(
        !main_snap.files.keys().any(|k| k.starts_with(".orca")),
        "main TreeSnapshot must exclude all .orca/ paths"
    );
    assert!(
        !wt_snap.files.keys().any(|k| k.starts_with(".orca")),
        "worktree TreeSnapshot must exclude all .orca/ paths"
    );
    Ok(())
}

#[test]
fn phase1_worktree_inherits_main_repo_policy_and_cli_check_passes() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let main_repo = tmp.path().join("main-repo");
    let wt_a = tmp.path().join("wt-a");
    let base_sha = create_multi_crate_git_repo(&main_repo)?;
    add_worktree(&main_repo, &wt_a, "worker-p1-policy", &base_sha)?;

    let canonical_main = fs::canonicalize(&main_repo)?;
    assert_eq!(resolve_main_repo_root(&main_repo), canonical_main);
    assert_eq!(resolve_main_repo_root(&wt_a), canonical_main);
    assert_eq!(
        resolve_main_repo_root(&wt_a.join("crates/core-lib/src")),
        canonical_main
    );
    assert_eq!(
        resolve_git_common_dir(&wt_a),
        Some(canonical_main.join(".git"))
    );

    // Write & lock policy ONLY in `main_repo/.orca/policy.toml` (worktree has NO `.orca/policy.toml`).
    let init_out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args([
            "policy",
            "init",
            "--repo",
            &main_repo.to_string_lossy(),
            "--preset",
            "rust-multi-tier",
            "--project-name",
            "worktree-inherited-demo",
        ])
        .output()?;
    assert!(init_out.status.success());

    let lock_out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args(["policy", "lock", "--repo", &main_repo.to_string_lossy()])
        .output()?;
    assert!(
        lock_out.status.success(),
        "policy lock failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    assert!(!wt_a.join(DEFAULT_REPO_POLICY_TOML).exists());

    // Direct API lookup from linked worktree and nested subdir resolves `<main_repo>/.orca/policy.toml`.
    let (pol_wt, src_wt) = WorkspacePolicy::load_for_repo(&wt_a, None)?;
    assert_eq!(pol_wt.project_name, "worktree-inherited-demo");
    assert_eq!(src_wt, Some(canonical_main.join(DEFAULT_REPO_POLICY_TOML)));

    let (pol_sub, src_sub) = WorkspacePolicy::load_for_repo(&wt_a.join("crates/core-lib"), None)?;
    assert_eq!(pol_sub.project_name, "worktree-inherited-demo");
    assert_eq!(src_sub, Some(canonical_main.join(DEFAULT_REPO_POLICY_TOML)));

    // CLI `policy check --repo <worktree>` inherits main repo policy & lockfile seamlessly.
    let check_wt = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args(["policy", "check", "--repo", &wt_a.to_string_lossy()])
        .output()?;
    assert!(
        check_wt.status.success(),
        "policy check from worktree failed: stdout={} stderr={}",
        String::from_utf8_lossy(&check_wt.stdout),
        String::from_utf8_lossy(&check_wt.stderr)
    );
    Ok(())
}

#[test]
fn phase1_git_info_exclude_preserves_gitignore_and_passes_doctor_in_main_and_worktree() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let main_repo = tmp.path().join("main-repo");
    let wt_a = tmp.path().join("wt-a");
    let base_sha = create_multi_crate_git_repo(&main_repo)?;
    add_worktree(&main_repo, &wt_a, "worker-p1-exclude", &base_sha)?;

    let gitignore_before = fs::read(main_repo.join(".gitignore"))?;

    let init_out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args([
            "policy",
            "init",
            "--repo",
            &main_repo.to_string_lossy(),
            "--preset",
            "rust-multi-tier",
        ])
        .output()?;
    assert!(init_out.status.success());

    let lock_out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args(["policy", "lock", "--repo", &main_repo.to_string_lossy()])
        .output()?;
    assert!(lock_out.status.success());

    // `.gitignore` MUST remain 100% untouched byte-for-byte.
    let gitignore_after = fs::read(main_repo.join(".gitignore"))?;
    assert_eq!(gitignore_before, gitignore_after);

    // `<main_repo>/.git/info/exclude` contains `.orca/`, and calling `ensure_git_info_exclude_orca` again is idempotent.
    let exclude_content = fs::read_to_string(main_repo.join(".git/info/exclude"))?;
    assert!(exclude_content.lines().any(|l| l.trim() == ".orca/"));
    assert!(!ensure_git_info_exclude_orca(&main_repo)?);
    assert!(!ensure_git_info_exclude_orca(&wt_a)?);

    // Both `main_repo` and linked `wt_a` ignore `.orca/policy.toml` & `.orca/state/kernel.sqlite`.
    for target in [&main_repo, &wt_a] {
        for rel in [DEFAULT_REPO_POLICY_TOML, ".orca/state/kernel.sqlite"] {
            let status = Command::new("git")
                .arg("-C")
                .arg(target)
                .args(["check-ignore", "-q", rel])
                .status()?;
            assert!(
                status.success(),
                "expected `{rel}` to be git-ignored in {}",
                target.display()
            );
        }
    }

    // Even after `git add -A`, zero `.orca/` files enter git index.
    git_cmd(&main_repo, &["add", "-A"])?;
    let tracked_orca = git_cmd(&main_repo, &["ls-files", "--", ".orca"])?;
    assert!(
        tracked_orca.is_empty(),
        "expected 0 tracked `.orca/` files, got: {tracked_orca}"
    );

    // `doctor` `repo_hygiene` check passes on BOTH `main_repo` AND `wt_a`!
    let main_check = doctor_repo_hygiene_check(&main_repo)?;
    assert_eq!(
        main_check.status,
        DoctorCheckStatus::Pass,
        "main_repo hygiene check should PASS: {main_check:?}"
    );
    let wt_check = doctor_repo_hygiene_check(&wt_a)?;
    assert_eq!(
        wt_check.status,
        DoctorCheckStatus::Pass,
        "worktree hygiene check should PASS: {wt_check:?}"
    );
    Ok(())
}

#[test]
fn phase1_shadow_backup_and_policy_restore_survive_git_clean_fdx() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let main_repo = tmp.path().join("main-repo");
    let wt_a = tmp.path().join("wt-a");
    let base_sha = create_multi_crate_git_repo(&main_repo)?;
    add_worktree(&main_repo, &wt_a, "worker-p1-restore", &base_sha)?;

    let init_out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args([
            "policy",
            "init",
            "--repo",
            &main_repo.to_string_lossy(),
            "--preset",
            "rust-multi-tier",
            "--project-name",
            "restore-demo",
        ])
        .output()?;
    assert!(init_out.status.success());

    // Add optional IR + canonical projection files so the entire 4-file governance bundle is mirrored.
    let spec_ir_bytes = "schema_version = 1\n# demo spec ir\n";
    let canonical_md_bytes = "<!-- AUTO-GENERATED -->\n# Canonical Spec\n";
    fs::write(main_repo.join(DEFAULT_REPO_SPEC_IR_TOML), spec_ir_bytes)?;
    fs::write(main_repo.join(DEFAULT_REPO_CANONICAL_MD), canonical_md_bytes)?;

    let lock_out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args(["policy", "lock", "--repo", &main_repo.to_string_lossy()])
        .output()?;
    assert!(
        lock_out.status.success(),
        "policy lock failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );

    let original_policy = fs::read_to_string(main_repo.join(DEFAULT_REPO_POLICY_TOML))?;
    let original_lock = fs::read_to_string(main_repo.join(DEFAULT_REPO_POLICY_LOCK))?;

    let cache_root = kernel_home.join("policy-cache");
    assert!(has_policy_shadow_backup(&main_repo, Some(&cache_root)));
    let repo_cache_dir = repo_policy_cache_dir(&main_repo, Some(&cache_root))?;
    assert!(repo_cache_dir.join("metadata.json").is_file());
    assert!(repo_cache_dir.join("spec.ir.toml").is_file());
    assert!(repo_cache_dir.join("policy.toml").is_file());
    assert!(repo_cache_dir.join("policy.lock").is_file());
    assert!(repo_cache_dir.join("SPEC-CANONICAL.md").is_file());

    // Simulate catastrophic `git clean -fdx` wiping `.orca/`.
    fs::remove_dir_all(main_repo.join(".orca"))?;
    assert!(!main_repo.join(DEFAULT_REPO_POLICY_TOML).exists());

    let check_missing = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args(["policy", "check", "--repo", &main_repo.to_string_lossy()])
        .output()?;
    assert!(!check_missing.status.success());

    // Restore via CLI from inside linked worktree using `--cache-dir` (verifies worktree resolution + restore).
    let restore_out = Command::new(orca_kernel_bin())
        .args([
            "policy",
            "restore",
            "--repo",
            &wt_a.to_string_lossy(),
            "--cache-dir",
            &cache_root.to_string_lossy(),
        ])
        .output()?;
    assert!(
        restore_out.status.success(),
        "policy restore failed: stdout={} stderr={}",
        String::from_utf8_lossy(&restore_out.stdout),
        String::from_utf8_lossy(&restore_out.stderr)
    );
    let restore_json: serde_json::Value = serde_json::from_slice(&restore_out.stdout)?;
    assert_eq!(
        restore_json["restored_files"].as_array().map(Vec::len),
        Some(4)
    );

    // All 4 files restored identically in `<main_repo>/.orca/` and `policy check` PASSES again.
    assert_eq!(
        fs::read_to_string(main_repo.join(DEFAULT_REPO_SPEC_IR_TOML))?,
        spec_ir_bytes
    );
    assert_eq!(
        fs::read_to_string(main_repo.join(DEFAULT_REPO_POLICY_TOML))?,
        original_policy
    );
    assert_eq!(
        fs::read_to_string(main_repo.join(DEFAULT_REPO_POLICY_LOCK))?,
        original_lock
    );
    assert_eq!(
        fs::read_to_string(main_repo.join(DEFAULT_REPO_CANONICAL_MD))?,
        canonical_md_bytes
    );

    let check_restored = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args(["policy", "check", "--repo", &main_repo.to_string_lossy()])
        .output()?;
    assert!(
        check_restored.status.success(),
        "policy check after restore failed: {}",
        String::from_utf8_lossy(&check_restored.stderr)
    );
    Ok(())
}

#[test]
fn phase1_doctor_warns_on_neutral_scaffold_and_tracked_orca_files() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let main_repo = tmp.path().join("main-repo");
    let _ = create_multi_crate_git_repo(&main_repo)?;

    // 1. Multi-crate workspace locked with `--preset neutral` (empty `topology.rules`) -> WARN!
    let init_out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args([
            "policy",
            "init",
            "--repo",
            &main_repo.to_string_lossy(),
            "--preset",
            "neutral",
        ])
        .output()?;
    assert!(init_out.status.success());
    let lock_out = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args(["policy", "lock", "--repo", &main_repo.to_string_lossy()])
        .output()?;
    assert!(lock_out.status.success());

    let scaffold_check = doctor_repo_hygiene_check(&main_repo)?;
    assert_eq!(scaffold_check.status, DoctorCheckStatus::Warn);
    assert!(
        scaffold_check
            .detail
            .contains("unconfigured neutral scaffold"),
        "expected neutral scaffold warning, got: {}",
        scaffold_check.detail
    );

    // 2. Replace with `rust-multi-tier`, re-lock, then force-track `.orca/policy.toml` -> WARN!
    let init_mt = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args([
            "policy",
            "init",
            "--repo",
            &main_repo.to_string_lossy(),
            "--preset",
            "rust-multi-tier",
        ])
        .output()?;
    assert!(init_mt.status.success());
    let lock_mt = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", &kernel_home)
        .args(["policy", "lock", "--repo", &main_repo.to_string_lossy()])
        .output()?;
    assert!(lock_mt.status.success());

    git_cmd(&main_repo, &["add", "-f", DEFAULT_REPO_POLICY_TOML])?;
    let tracked_check = doctor_repo_hygiene_check(&main_repo)?;
    assert_eq!(tracked_check.status, DoctorCheckStatus::Warn);
    assert!(
        tracked_check.detail.contains("tracked file(s) found under `.orca/`"),
        "expected tracked .orca warning, got: {}",
        tracked_check.detail
    );

    // Untracking `.orca/policy.toml` restores clean PASS!
    git_cmd(&main_repo, &["rm", "--cached", DEFAULT_REPO_POLICY_TOML])?;
    let clean_check = doctor_repo_hygiene_check(&main_repo)?;
    assert_eq!(clean_check.status, DoctorCheckStatus::Pass);

    Ok(())
}
