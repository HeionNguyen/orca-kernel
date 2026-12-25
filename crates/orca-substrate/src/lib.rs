pub mod build_env;
pub mod commit;
pub mod cow;
pub mod gc;
pub mod git_delivery;
pub mod sandbox;
pub mod snapshot;
pub mod worktree;

pub use build_env::{HermeticBuildEnv, find_executable_on_path};
pub use commit::{
    ScopedPatch, WaveCommitResult, commit_wave_transactional, extract_scoped_patch,
    verify_footprint_containment,
};
pub use cow::{SlotHandle, SlotManager};
pub use gc::run_garbage_collection;
pub use git_delivery::{
    assert_not_protected_branch, check_github_pr_ci, compute_delivery_action_hash, merge_github_pr,
    prepare_local_delivery_branch, push_delivery_branch, render_delivery_branch_name,
    render_provenance_commit_message, render_verification_dossier, sync_github_pr,
};
pub use sandbox::{
    SandboxExecOutput, SandboxMode, SandboxPolicy, detect_kernel_confinement,
    generate_macos_sbpl_profile, run_sandboxed_command,
};
pub use snapshot::{TreeDiff, TreeSnapshot};
pub use worktree::{
    ExternalWorktreeDiff, apply_external_diff_to_slot, assert_held_out_immutable,
    checkout_or_create_integration_branch, commit_integrated_wave_git,
    extract_external_worktree_diff, materialize_base_sha_into_slot,
};

#[cfg(test)]
mod tests {
    use std::fs;

    use orca_types::OrcaResult;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn slot_manager_provisions_isolated_cow_slots_and_commits_disjoint_wave() -> OrcaResult<()> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        let state = temp.path().join("state");
        fs::create_dir_all(repo.join("crates/a/src"))?;
        fs::create_dir_all(repo.join("crates/b/src"))?;
        fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() -> u32 { 1 }\n")?;
        fs::write(repo.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 2 }\n")?;

        let manager = SlotManager::new(&state)?;
        let slot_a = manager.provision_slot("slot-a", &repo)?;
        let slot_b = manager.provision_slot("slot-b", &repo)?;

        // CARGO_TARGET_DIR MUST live outside slot_root.
        assert!(!slot_a.target_dir.starts_with(&slot_a.slot_root));
        assert!(!slot_b.target_dir.starts_with(&slot_b.slot_root));

        fs::write(
            slot_a.slot_root.join("crates/a/src/lib.rs"),
            "pub fn a() -> u32 { 10 }\n",
        )?;
        fs::write(
            slot_b.slot_root.join("crates/b/src/lib.rs"),
            "pub fn b() -> u32 { 20 }\n",
        )?;

        let patch_a = extract_scoped_patch("stage-a", &slot_a, &["crates/a".to_string()])?;
        let patch_b = extract_scoped_patch("stage-b", &slot_b, &["crates/b".to_string()])?;

        let commit = commit_wave_transactional(&repo, &[patch_a, patch_b])?;
        assert_eq!(commit.stage_count, 2);
        assert_eq!(commit.committed_files.len(), 2);
        assert_eq!(
            fs::read_to_string(repo.join("crates/a/src/lib.rs"))?,
            "pub fn a() -> u32 { 10 }\n"
        );
        assert_eq!(
            fs::read_to_string(repo.join("crates/b/src/lib.rs"))?,
            "pub fn b() -> u32 { 20 }\n"
        );
        Ok(())
    }

    #[tokio::test]
    async fn sandbox_airlock_rolls_back_out_of_frame_write() -> OrcaResult<()> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        let state = temp.path().join("state");
        fs::create_dir_all(repo.join("crates/a/src"))?;
        fs::create_dir_all(repo.join("crates/b/src"))?;
        fs::write(repo.join("crates/a/src/lib.rs"), "original_a\n")?;
        fs::write(repo.join("crates/b/src/lib.rs"), "original_b\n")?;

        let manager = SlotManager::new(&state)?;
        let slot = manager.provision_slot("slot-rogue", &repo)?;
        let env = HermeticBuildEnv::for_slot(&slot, true);

        let policy = SandboxPolicy {
            slot_root: slot.slot_root.clone(),
            tmp_dir: slot.tmp_dir.clone(),
            write_footprint: vec!["crates/a".to_string()],
            denied_read_prefixes: vec!["held_out_tests".to_string()],
            allow_network: false,
            timeout_secs: 10,
            mode: SandboxMode::TransactionalAirlock,
        };

        // Attempt a rogue write to crates/b/src/lib.rs outside W_i = crates/a.
        let res = run_sandboxed_command(
            &policy,
            "sh",
            &[
                "-c".to_string(),
                "echo hacked > crates/b/src/lib.rs".to_string(),
            ],
            &env.env_vars,
        )
        .await;
        assert!(res.is_err());

        // Out-of-frame file MUST be rolled back to its original bytes!
        assert_eq!(
            fs::read_to_string(slot.slot_root.join("crates/b/src/lib.rs"))?,
            "original_b\n"
        );
        Ok(())
    }

    #[tokio::test]
    async fn hermetic_offline_env_overrides_poisoned_cargo_rustc_wrapper() -> OrcaResult<()> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        let state = temp.path().join("state");
        let poisoned_cargo_home = temp.path().join("cargo-home");
        fs::create_dir_all(repo.join("src"))?;
        fs::create_dir_all(&poisoned_cargo_home)?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"hermetic-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n")?;
        // Simulate a user `~/.cargo/config.toml` that enables sccache (or an unusable wrapper inside Seatbelt).
        fs::write(
            poisoned_cargo_home.join("config.toml"),
            "[build]\nrustc-wrapper = \"/nonexistent/sccache-blocked-in-sandbox\"\n",
        )?;

        let manager = SlotManager::new(&state)?;
        let slot = manager.provision_slot("slot-hermetic-wrapper", &repo)?;
        let mut env = HermeticBuildEnv::for_slot(&slot, true);
        assert!(!env.sccache_enabled);
        assert_eq!(env.env_vars.get("RUSTC_WRAPPER").map(String::as_str), Some(""));
        assert_eq!(
            env.env_vars
                .get("CARGO_BUILD_RUSTC_WRAPPER")
                .map(String::as_str),
            Some("")
        );
        assert_eq!(
            env.env_vars
                .get("RUSTC_WORKSPACE_WRAPPER")
                .map(String::as_str),
            Some("")
        );
        assert_eq!(
            env.env_vars
                .get("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
                .map(String::as_str),
            Some("")
        );

        env.env_vars.insert(
            "CARGO_HOME".to_string(),
            poisoned_cargo_home.to_string_lossy().into_owned(),
        );

        let policy = SandboxPolicy {
            slot_root: slot.slot_root.clone(),
            tmp_dir: slot.tmp_dir.clone(),
            write_footprint: vec![".".to_string()],
            denied_read_prefixes: Vec::new(),
            allow_network: false,
            timeout_secs: 60,
            mode: SandboxMode::TransactionalAirlock,
        };

        let out = run_sandboxed_command(
            &policy,
            "cargo",
            &["check".to_string(), "--offline".to_string()],
            &env.env_vars,
        )
        .await?;
        assert_eq!(
            out.exit_code, 0,
            "cargo check must ignore poisoned rustc-wrapper in offline sandbox: stderr={}",
            out.stderr
        );
        Ok(())
    }
}
