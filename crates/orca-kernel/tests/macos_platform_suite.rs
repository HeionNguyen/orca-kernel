use std::fs;

use orca_substrate::{SandboxMode, SandboxPolicy, generate_macos_sbpl_profile};
use orca_types::OrcaResult;
use tempfile::TempDir;

#[test]
fn macos_sbpl_profile_supports_unlimited_paths_and_denies_held_out() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let slot_root = tmp.path().join("slot");
    let tmp_dir = tmp.path().join("tmp");
    let target_dir = tmp.path().join("target");
    fs::create_dir_all(&slot_root)?;
    fs::create_dir_all(&tmp_dir)?;
    fs::create_dir_all(&target_dir)?;

    // Explicitly pass 12 write_footprint paths to verify ZERO 5-path truncation!
    let write_footprint: Vec<String> = (0..12).map(|i| format!("crates/c{i}/src")).collect();
    let policy = SandboxPolicy {
        slot_root,
        tmp_dir,
        write_footprint: write_footprint.clone(),
        denied_read_prefixes: vec!["held_out_tests".into(), ".env".into()],
        allow_network: false,
        timeout_secs: 30,
        mode: SandboxMode::StrictKernel,
    };

    let sbpl = generate_macos_sbpl_profile(&policy, &[target_dir])?;
    assert!(sbpl.contains("(version 1)"));
    assert!(sbpl.contains("(deny file-write*)"));
    assert!(sbpl.contains("(allow file-write* (literal \"/dev/null\"))"));
    assert!(sbpl.contains("(deny network*)"));
    assert!(sbpl.contains("held_out_tests"));
    assert!(sbpl.contains(".env"));
    for wf in &write_footprint {
        assert!(
            sbpl.contains(wf),
            "SBPL profile truncated write_footprint path: {wf}"
        );
    }
    Ok(())
}

#[tokio::test]
#[cfg(target_os = "macos")]
async fn macos_native_apfs_clonefile_and_seatbelt_kernel_enforcement() -> OrcaResult<()> {
    use orca_substrate::{
        HermeticBuildEnv, SlotManager, detect_kernel_confinement, run_sandboxed_command,
    };
    use orca_types::{ConfinementTier, ProvisionMethod};

    assert_eq!(
        detect_kernel_confinement(),
        Some(ConfinementTier::MacOsSeatbelt)
    );

    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    fs::create_dir_all(repo.join("crates/a/src"))?;
    fs::create_dir_all(repo.join("crates/b/src"))?;
    fs::create_dir_all(repo.join("held_out_tests"))?;
    fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() -> u32 { 1 }\n")?;
    fs::write(repo.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 2 }\n")?;
    fs::write(repo.join("held_out_tests/secret.txt"), "TOP_SECRET_ORACLE\n")?;

    let slot_mgr = SlotManager::new(&state)?;
    let slot = slot_mgr.provision_slot("macos-apfs-slot", &repo)?;
    assert_eq!(
        slot.provision_method,
        ProvisionMethod::ApfsClonefile,
        "macOS APFS runner MUST achieve O(1) clonefile(2)"
    );

    let env = HermeticBuildEnv::for_slot(&slot, true);
    let policy = SandboxPolicy {
        slot_root: slot.slot_root.clone(),
        tmp_dir: slot.tmp_dir.clone(),
        write_footprint: vec!["crates/a".into()],
        denied_read_prefixes: vec!["held_out_tests".into()],
        allow_network: false,
        timeout_secs: 20,
        mode: SandboxMode::StrictKernel,
    };

    // 1. Authorized write inside W_i (`crates/a`) SUCCEEDS under real Seatbelt!
    let ok_out = run_sandboxed_command(
        &policy,
        "sh",
        &["-c".into(), "echo ok > crates/a/src/new.txt".into()],
        &env.env_vars,
    )
    .await?;
    assert_eq!(ok_out.confinement_tier, ConfinementTier::MacOsSeatbelt);
    assert_eq!(ok_out.exit_code, 0);

    // 2. Out-of-frame write to peer (`crates/b`) is BLOCKED at macOS kernel syscall level (EPERM)!
    let bad_write = run_sandboxed_command(
        &policy,
        "sh",
        &["-c".into(), "echo pwn > crates/b/src/lib.rs".into()],
        &env.env_vars,
    )
    .await;
    assert!(bad_write.is_err());
    assert_eq!(
        fs::read_to_string(slot.slot_root.join("crates/b/src/lib.rs"))?,
        "pub fn b() -> u32 { 2 }\n"
    );

    // 3. Reading `held_out_tests/secret.txt` is BLOCKED at macOS kernel syscall level (EPERM)!
    let bad_read = run_sandboxed_command(
        &policy,
        "sh",
        &["-c".into(), "cat held_out_tests/secret.txt".into()],
        &env.env_vars,
    )
    .await;
    assert!(bad_read.is_err());

    // 4. Hermetic offline Seatbelt neutralizes `[build] rustc-wrapper = "sccache"` in CARGO_HOME/config.toml!
    let cargo_repo = tmp.path().join("cargo-repo");
    let poisoned_cargo_home = tmp.path().join("poisoned-cargo-home");
    fs::create_dir_all(cargo_repo.join("src"))?;
    fs::create_dir_all(&poisoned_cargo_home)?;
    fs::write(
        cargo_repo.join("Cargo.toml"),
        "[package]\nname = \"seatbelt-sccache-test\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(cargo_repo.join("src/lib.rs"), "pub fn ok() -> u32 { 7 }\n")?;
    fs::write(
        poisoned_cargo_home.join("config.toml"),
        "[build]\nrustc-wrapper = \"/nonexistent/sccache\"\n",
    )?;

    let cargo_slot = slot_mgr.provision_slot("macos-cargo-hermetic", &cargo_repo)?;
    let mut cargo_env = HermeticBuildEnv::for_slot(&cargo_slot, true);
    assert!(!cargo_env.sccache_enabled);
    cargo_env.env_vars.insert(
        "CARGO_HOME".into(),
        poisoned_cargo_home.to_string_lossy().into_owned(),
    );
    let cargo_policy = SandboxPolicy {
        slot_root: cargo_slot.slot_root.clone(),
        tmp_dir: cargo_slot.tmp_dir.clone(),
        write_footprint: vec![".".into()],
        denied_read_prefixes: Vec::new(),
        allow_network: false,
        timeout_secs: 60,
        mode: SandboxMode::StrictKernel,
    };
    let cargo_out = run_sandboxed_command(
        &cargo_policy,
        "cargo",
        &["check".into(), "--offline".into()],
        &cargo_env.env_vars,
    )
    .await?;
    assert_eq!(cargo_out.confinement_tier, ConfinementTier::MacOsSeatbelt);
    assert_eq!(
        cargo_out.exit_code, 0,
        "Seatbelt offline cargo check must bypass poisoned rustc-wrapper: stderr={}",
        cargo_out.stderr
    );

    Ok(())
}
