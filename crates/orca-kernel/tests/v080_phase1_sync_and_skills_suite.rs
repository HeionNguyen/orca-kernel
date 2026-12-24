use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_kernel::{
    SyncBotsOptions, format_role_marker, parse_role_marker_from_soul, sync_orca_bots,
    validate_bot_packs,
};
use orca_types::{OrcaResult, PackAxiomPolicy, sha256_hex};
use tempfile::TempDir;

fn orca_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn workspace_root() -> OrcaResult<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| orca_types::OrcaError::Internal("cannot resolve workspace root".into()))
}

fn file_sha256(path: &Path) -> OrcaResult<String> {
    Ok(sha256_hex(&fs::read(path)?))
}

fn seed_ui_bot(
    bots_root: &Path,
    folder: &str,
    id: &str,
    name: &str,
) -> OrcaResult<BTreeMap<PathBuf, String>> {
    let bot_dir = bots_root.join(folder);
    fs::create_dir_all(bot_dir.join("memory"))?;
    fs::create_dir_all(bot_dir.join(".orca"))?;
    fs::create_dir_all(bot_dir.join("skills/user-custom-skill"))?;
    fs::create_dir_all(bot_dir.join("skills/orca-kernel-legacy"))?;

    let bot_json = bot_dir.join("bot.json");
    let agents_md = bot_dir.join("AGENTS.md");
    let claude_md = bot_dir.join("CLAUDE.md");
    let memory_md = bot_dir.join("MEMORY.md");
    let memory_note = bot_dir.join("memory/2026-notes.md");
    let bot_tools = bot_dir.join(".orca/bot-tools.json");
    let user_skill = bot_dir.join("skills/user-custom-skill/SKILL.md");

    fs::write(
        &bot_json,
        serde_json::to_vec_pretty(&serde_json::json!({
            "id": id,
            "name": name,
            "agent": "claude",
            "hostMcpServers": true
        }))?,
    )?;
    fs::write(&agents_md, format!("# {name}\nManaged by Orca.\n"))?;
    fs::write(&claude_md, "@AGENTS.md\n")?;
    fs::write(&memory_md, "# Memory\n- 2026-12-24 sacred owner memory\n")?;
    fs::write(&memory_note, "never delete or overwrite this file\n")?;
    fs::write(&bot_tools, "{\"servers\":[]}\n")?;
    fs::write(
        &user_skill,
        "---\nname: user-custom-skill\ndescription: Owner custom skill preserved by sync-bots.\n---\n# Custom\n",
    )?;
    fs::write(
        bot_dir.join("skills/orca-kernel-legacy/SKILL.md"),
        "---\nname: orca-kernel-legacy\ndescription: Stale kernel skill.\n---\n",
    )?;
    fs::write(bot_dir.join("SOUL.md"), "# Old Seed Soul\nReplace me.\n")?;

    let mut protected = BTreeMap::new();
    for p in [
        bot_json,
        agents_md,
        claude_md,
        memory_md,
        memory_note,
        bot_tools,
        user_skill,
    ] {
        let digest = file_sha256(&p)?;
        protected.insert(p, digest);
    }
    Ok(protected)
}

#[test]
fn phase1_sync_bots_s1_preserves_sacred_files_and_supports_custom_folder_mappings()
-> OrcaResult<()> {
    let root = workspace_root()?;
    let packs_dir = root.join("bot-packs");
    let tmp = TempDir::new()?;
    let orca_bots_dir = tmp.path().join("bots");
    let worker_skill_dir = tmp.path().join("agents-skills/orca-kernel-worker");
    fs::create_dir_all(&orca_bots_dir)?;

    // Create 6 UI bots (including non-default folder `lead-2` with display name `Kernel Lead`).
    let mut all_protected = BTreeMap::new();
    for (folder, id, name) in [
        ("lead-2", "bot-id-lead", "Kernel Lead"),
        ("core", "bot-id-core", "Core"),
        ("backend", "bot-id-backend", "Backend"),
        ("frontend", "bot-id-frontend", "Frontend"),
        ("audit", "bot-id-audit", "Audit"),
        ("ops", "bot-id-ops", "Ops"),
    ] {
        all_protected.extend(seed_ui_bot(&orca_bots_dir, folder, id, name)?);
    }

    // Also add an orphan directory WITHOUT bot.json — sync-bots MUST ignore it completely.
    let orphan_dir = orca_bots_dir.join("orphan-no-bot-json");
    fs::create_dir_all(&orphan_dir)?;
    fs::write(orphan_dir.join("SOUL.md"), "untouched orphan\n")?;

    // 1. Dry-run MUST perform zero writes.
    let mut mappings = BTreeMap::new();
    mappings.insert("lead".to_string(), "Kernel Lead".to_string());
    let dry_report = sync_orca_bots(&SyncBotsOptions {
        packs_dir: packs_dir.clone(),
        orca_bots_dir: orca_bots_dir.clone(),
        role_mappings: mappings.clone(),
        worker_skill_dir: Some(worker_skill_dir.clone()),
        dry_run: true,
    })?;
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.synced_bots.len(), 6);
    assert_eq!(
        fs::read_to_string(orca_bots_dir.join("lead-2/SOUL.md"))?,
        "# Old Seed Soul\nReplace me.\n"
    );
    assert!(!worker_skill_dir.join("SKILL.md").exists());

    // 2. Real CLI invocation via compiled `orca-kernel sync-bots`.
    let out = Command::new(orca_bin())
        .args([
            "sync-bots",
            "--packs-dir",
            &packs_dir.display().to_string(),
            "--orca-bots-dir",
            &orca_bots_dir.display().to_string(),
            "--map",
            "lead=Kernel Lead",
            "--worker-skill-dir",
            &worker_skill_dir.display().to_string(),
        ])
        .output()?;
    assert!(
        out.status.success(),
        "sync-bots CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["dry_run"], false);
    assert_eq!(parsed["synced_bots"].as_array().map(Vec::len), Some(6));

    // 3. Verify Mode S1 full SOUL.md overwrite + surgical skills/orca-kernel-<role>/ overlay.
    for (role, folder) in [
        ("lead", "lead-2"),
        ("core", "core"),
        ("backend", "backend"),
        ("frontend", "frontend"),
        ("audit", "audit"),
        ("ops", "ops"),
    ] {
        let bot_dir = orca_bots_dir.join(folder);
        let expected_soul = fs::read_to_string(packs_dir.join(role).join("SOUL.md"))?;
        let actual_soul = fs::read_to_string(bot_dir.join("SOUL.md"))?;
        assert_eq!(actual_soul, expected_soul);
        assert_eq!(parse_role_marker_from_soul(&actual_soul).as_deref(), Some(role));

        let skill_dir = bot_dir.join("skills").join(format!("orca-kernel-{role}"));
        let skill_file = skill_dir.join("SKILL.md");
        assert!(skill_file.is_file());
        assert!(!fs::symlink_metadata(&skill_file)?.file_type().is_symlink());
        let skill_text = fs::read_to_string(&skill_file)?;
        assert!(skill_text.contains(&format!("name: orca-kernel-{role}")));
        assert!(skill_dir.join("references").is_dir());

        // Stale kernel skill directory was cleaned up.
        assert!(!bot_dir.join("skills/orca-kernel-legacy").exists());
    }

    // 4. Verify EVERY protected file kept its exact byte-for-byte SHA-256 digest!
    for (protected_path, expected_digest) in &all_protected {
        let actual_digest = file_sha256(protected_path)?;
        assert_eq!(
            &actual_digest,
            expected_digest,
            "sync-bots MUST NOT touch protected file {}",
            protected_path.display()
        );
    }

    // 5. Orphan folder without bot.json untouched.
    assert_eq!(
        fs::read_to_string(orphan_dir.join("SOUL.md"))?,
        "untouched orphan\n"
    );

    // 6. Universal Worker Skill stub installed cleanly as a regular file.
    let worker_stub = worker_skill_dir.join("SKILL.md");
    assert!(worker_stub.is_file());
    assert!(!fs::symlink_metadata(&worker_stub)?.file_type().is_symlink());
    let stub_body = fs::read_to_string(&worker_stub)?;
    assert!(stub_body.contains("orca-kernel skills get worker"));

    Ok(())
}

#[test]
fn phase1_sync_bots_fails_closed_when_ui_bot_missing_or_ambiguous() -> OrcaResult<()> {
    let root = workspace_root()?;
    let packs_dir = root.join("bot-packs");
    let tmp = TempDir::new()?;
    let orca_bots_dir = tmp.path().join("bots");
    fs::create_dir_all(&orca_bots_dir)?;

    // Only create 1 of the 6 bots (missing the remaining 5).
    seed_ui_bot(&orca_bots_dir, "lead", "id-lead", "Lead")?;
    let err = sync_orca_bots(&SyncBotsOptions {
        packs_dir: packs_dir.clone(),
        orca_bots_dir: orca_bots_dir.clone(),
        role_mappings: BTreeMap::new(),
        worker_skill_dir: None,
        dry_run: false,
    });
    assert!(err.is_err());

    // Ensure no missing bot folder was created behind Orca's back!
    assert!(!orca_bots_dir.join("backend").exists());
    assert!(!orca_bots_dir.join("ops").exists());

    // Unknown --map role key rejected upfront.
    let mut bad_map = BTreeMap::new();
    bad_map.insert("nonexistent-role".to_string(), "Lead".to_string());
    let err_map = sync_orca_bots(&SyncBotsOptions {
        packs_dir,
        orca_bots_dir,
        role_mappings: bad_map,
        worker_skill_dir: None,
        dry_run: true,
    });
    assert!(err_map.is_err());
    Ok(())
}

#[test]
fn phase1_skills_cli_and_soul_role_marker_validation() -> OrcaResult<()> {
    // 1. CLI `skills list`, `skills get worker`, `skills get lead --reference reconciliation-and-cli`.
    let list_out = Command::new(orca_bin()).args(["skills", "list"]).output()?;
    assert!(list_out.status.success());
    let topics: serde_json::Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(topics.as_array().map(Vec::len), Some(7));

    let worker_out = Command::new(orca_bin())
        .args(["skills", "get", "worker"])
        .output()?;
    assert!(worker_out.status.success());
    let worker_md = String::from_utf8_lossy(&worker_out.stdout);
    assert!(worker_md.contains("Ephemeral Worker Loop"));
    assert!(worker_md.contains("stage-lease.json"));

    let ref_out = Command::new(orca_bin())
        .args(["skills", "get", "lead", "--reference", "reconciliation-and-cli"])
        .output()?;
    assert!(ref_out.status.success());
    assert!(String::from_utf8_lossy(&ref_out.stdout).contains("orca-kernel"));

    // 2. Role marker tamper MUST fail `validate_bot_packs`.
    let root = workspace_root()?;
    let tmp = TempDir::new()?;
    let pack_dst = tmp.path().join("ops");
    fs::create_dir_all(pack_dst.join("skills/workspace-lifecycle-ops/references"))?;
    fs::copy(root.join("bot-packs/ops/role.json"), pack_dst.join("role.json"))?;
    fs::copy(
        root.join("bot-packs/ops/skills/workspace-lifecycle-ops/SKILL.md"),
        pack_dst.join("skills/workspace-lifecycle-ops/SKILL.md"),
    )?;
    fs::copy(
        root.join("bot-packs/ops/skills/workspace-lifecycle-ops/references/sre-and-governance.md"),
        pack_dst.join("skills/workspace-lifecycle-ops/references/sre-and-governance.md"),
    )?;
    // Missing role marker -> rejected.
    fs::write(pack_dst.join("SOUL.md"), "# Ops without marker\n")?;
    let live = [
        "policy",
        "deliver",
        "gc",
        "verify-ledger",
        "recover",
        "scorecard",
        "validate-packs",
        "skills",
        "sync-bots",
        "adapter",
        "doctor",
        "slot",
        "schedule",
        "calibrate",
        "schema",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let axioms = PackAxiomPolicy {
        required_roles: vec!["ops".to_string()],
        ..Default::default()
    };
    assert!(validate_bot_packs(tmp.path(), &live, &axioms).is_err());

    // Mismatched role marker -> rejected.
    fs::write(
        pack_dst.join("SOUL.md"),
        format!("# Ops\n{}\n", format_role_marker("lead")),
    )?;
    assert!(validate_bot_packs(tmp.path(), &live, &axioms).is_err());

    // Exact role marker -> passes.
    fs::write(
        pack_dst.join("SOUL.md"),
        format!("# Ops\n{}\n", format_role_marker("ops")),
    )?;
    assert!(validate_bot_packs(tmp.path(), &live, &axioms).is_ok());

    Ok(())
}
