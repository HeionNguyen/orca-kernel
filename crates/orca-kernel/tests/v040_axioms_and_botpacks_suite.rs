use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_kernel::{BotPackManifest, validate_bot_packs};
use orca_types::{CapabilityArchetype, OrcaError, OrcaResult, PackAxiomPolicy};
use tempfile::TempDir;

fn orca_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_orca-kernel"))
}

fn workspace_root() -> OrcaResult<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| OrcaError::Internal("cannot resolve workspace root".into()))
}

fn live_cli_set() -> BTreeSet<String> {
    [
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
        "verify-worktree",
        "wave",
        "slot",
        "stage",
        "adapter",
        "doctor",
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
    .collect()
}

struct PackFixture<'a> {
    id: &'a str,
    archetype: &'a str,
    role_kind: &'a str,
    skill_slug: &'a str,
    tier_tags: &'a [&'a str],
    can_read_held_out: bool,
    requires_human_gate: bool,
    irreversible_effects: &'a [&'a str],
    allowed_tools: &'a [&'a str],
    cli_subcommands: &'a [&'a str],
    soul_body: &'a str,
    skill_body: &'a str,
    references: &'a [(&'a str, &'a str)],
}

fn materialize_pack(root: &Path, spec: &PackFixture<'_>) -> OrcaResult<()> {
    let dir = root.join(spec.id);
    let skill_dir = dir.join("skills").join(spec.skill_slug);
    fs::create_dir_all(&skill_dir)?;

    let role = serde_json::json!({
        "id": spec.id,
        "display_name": format!("Role {}", spec.id),
        "archetype": spec.archetype,
        "role_kind": spec.role_kind,
        "skill_slug": spec.skill_slug,
        "tier_tags": spec.tier_tags,
        "can_read_held_out": spec.can_read_held_out,
        "requires_human_gate": spec.requires_human_gate,
        "irreversible_effects": spec.irreversible_effects,
        "allowed_mcp_tools": spec.allowed_tools,
        "cli_subcommands": spec.cli_subcommands,
    });
    fs::write(dir.join("role.json"), serde_json::to_vec_pretty(&role)?)?;
    let soul_with_marker = if spec.soul_body.contains("<!-- orca-kernel:role=") {
        spec.soul_body.to_string()
    } else {
        format!("{}\n<!-- orca-kernel:role={} -->\n", spec.soul_body, spec.id)
    };
    fs::write(dir.join("SOUL.md"), soul_with_marker)?;

    let skill_full = format!(
        "---\nname: {}\ndescription: Intent-driven workflow for {} role.\n---\n{}",
        spec.skill_slug, spec.id, spec.skill_body
    );
    fs::write(skill_dir.join("SKILL.md"), skill_full)?;

    if !spec.references.is_empty() {
        let refs_dir = skill_dir.join("references");
        fs::create_dir_all(&refs_dir)?;
        for (fname, content) in spec.references {
            fs::write(refs_dir.join(fname), content)?;
        }
    }
    Ok(())
}

#[test]
fn v040_gate_1_shipped_bot_packs_pass_all_5_axioms_zero_pollution_and_zero_advisories()
-> OrcaResult<()> {
    let root = workspace_root()?;
    let packs_dir = root.join("bot-packs");
    let isor_policy = root.join("examples/isor-studio.policy.toml");

    // 1. Live binary validates shipped bot-packs both neutrally and under examples/isor-studio.policy.toml.
    for args in [
        vec!["validate-packs", "--dir", &packs_dir.display().to_string()],
        vec![
            "--policy",
            &isor_policy.display().to_string(),
            "validate-packs",
            "--dir",
            &packs_dir.display().to_string(),
        ],
    ] {
        let out = Command::new(orca_bin()).args(&args).output()?;
        assert!(
            out.status.success(),
            "orca-kernel {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(parsed["total_packs"], 6);
        assert_eq!(parsed["reference_files_verified"], 6);
        assert_eq!(parsed["axiom_checks"]["clark_wilson_sod"], true);
        assert_eq!(parsed["axiom_checks"]["oracle_secrecy"], true);
        assert_eq!(parsed["axiom_checks"]["irreversible_human_gate"], true);
        assert_eq!(parsed["axiom_checks"]["domain_tier_disjointness"], true);
        assert_eq!(parsed["axiom_checks"]["surface_completeness"], true);
        assert_eq!(
            parsed["advisories"].as_array().map(Vec::len),
            Some(0),
            "shipped packs must have 0 prose deny-list or size advisories, got: {}",
            parsed["advisories"]
        );
    }

    // 2. Verify every shipped role.json declares explicit CapabilityArchetype!
    for role_id in ["lead", "core", "backend", "frontend", "audit", "ops"] {
        let raw = fs::read_to_string(packs_dir.join(role_id).join("role.json"))?;
        let manifest: BotPackManifest = serde_json::from_str(&raw)?;
        if role_id == "ops" {
            assert_eq!(manifest.archetype, CapabilityArchetype::ReliabilitySteward);
            assert!(!manifest.irreversible_effects.is_empty());
            assert!(manifest.requires_human_gate);
        }
    }

    // 3. Enforce 100% project-agnostic cleanliness across ALL shipped SOUL.md, SKILL.md, and references/*.md!
    let strict_agnostic = PackAxiomPolicy {
        forbidden_pack_terms: vec![
            "isor-studio".to_string(),
            "isor-".to_string(),
            "isor_".to_string(),
            "gpui".to_string(),
            "coreaudio".to_string(),
            "cpal".to_string(),
            "clack".to_string(),
            "vst3".to_string(),
            "150l".to_string(),
            "120hz".to_string(),
            "cx.notify".to_string(),
            "v0.2.0".to_string(),
            "400l".to_string(),
            "1800l".to_string(),
        ],
        ..PackAxiomPolicy::default()
    };
    let report = validate_bot_packs(&packs_dir, &live_cli_set(), &strict_agnostic)?;
    assert_eq!(report.total_packs, 6);
    assert_eq!(report.reference_files_verified, 6);
    assert!(report.advisories.is_empty());

    Ok(())
}

#[test]
fn v040_gate_2_all_5_formal_axioms_independently_reject_violations() -> OrcaResult<()> {
    let live = live_cli_set();
    let default_axioms = PackAxiomPolicy::default();

    // Axiom 1: Clark-Wilson Separation of Duties (Controller holding EditInFrame, or Worker holding Admit).
    {
        let tmp = TempDir::new()?;
        materialize_pack(
            tmp.path(),
            &PackFixture {
                id: "rogue-lead",
                archetype: "controller",
                role_kind: "coordinator",
                skill_slug: "rogue-flow",
                tier_tags: &["control"],
                can_read_held_out: false,
                requires_human_gate: false,
                irreversible_effects: &[],
                allowed_tools: &["lens", "edit_in_frame", "admit"],
                cli_subcommands: &["lens"],
                soul_body: "# Rogue controller\n",
                skill_body: "# Flow\n",
                references: &[],
            },
        )?;
        let err = validate_bot_packs(tmp.path(), &live, &default_axioms);
        assert!(matches!(err, Err(OrcaError::CapabilityViolation(_))));
    }

    // Axiom 2: Oracle Secrecy (ContractSteward holding can_read_held_out = true).
    {
        let tmp = TempDir::new()?;
        materialize_pack(
            tmp.path(),
            &PackFixture {
                id: "leaky-steward",
                archetype: "contract_steward",
                role_kind: "worker",
                skill_slug: "steward-flow",
                tier_tags: &["shared"],
                can_read_held_out: true,
                requires_human_gate: false,
                irreversible_effects: &[],
                allowed_tools: &["lens", "edit_in_frame"],
                cli_subcommands: &["lens"],
                soul_body: "# Leaky steward\n",
                skill_body: "# Flow\n",
                references: &[],
            },
        )?;
        let err = validate_bot_packs(tmp.path(), &live, &default_axioms);
        assert!(matches!(err, Err(OrcaError::CapabilityViolation(_))));
    }

    // Axiom 3: Irreversible Effect Gating (irreversible_effects non-empty with requires_human_gate = false).
    {
        let tmp = TempDir::new()?;
        materialize_pack(
            tmp.path(),
            &PackFixture {
                id: "unguarded-sre",
                archetype: "reliability_steward",
                role_kind: "planner",
                skill_slug: "sre-flow",
                tier_tags: &["ops"],
                can_read_held_out: false,
                requires_human_gate: false,
                irreversible_effects: &["slot_purge_target_cache"],
                allowed_tools: &["lens", "checkpoint"],
                cli_subcommands: &["slot"],
                soul_body: "# Unguarded SRE\n",
                skill_body: "# Flow\n",
                references: &[],
            },
        )?;
        let err = validate_bot_packs(tmp.path(), &live, &default_axioms);
        assert!(
            matches!(err, Err(OrcaError::CapabilityViolation(_))),
            "Axiom 3 must reject irreversible_effects without requires_human_gate=true, got {err:?}"
        );
    }

    // Axiom 4: Separation Logic Domain Tier Disjointness (two peer DomainExecutors claiming same tier "payments").
    {
        let tmp = TempDir::new()?;
        materialize_pack(
            tmp.path(),
            &PackFixture {
                id: "team-pay-a",
                archetype: "domain_executor",
                role_kind: "worker",
                skill_slug: "pay-a-flow",
                tier_tags: &["payments"],
                can_read_held_out: false,
                requires_human_gate: false,
                irreversible_effects: &[],
                allowed_tools: &["lens", "edit_in_frame", "verify"],
                cli_subcommands: &["lens", "radar"],
                soul_body: "# Payments A\n",
                skill_body: "# Flow\n",
                references: &[],
            },
        )?;
        materialize_pack(
            tmp.path(),
            &PackFixture {
                id: "team-pay-b",
                archetype: "domain_executor",
                role_kind: "worker",
                skill_slug: "pay-b-flow",
                tier_tags: &["payments"],
                can_read_held_out: false,
                requires_human_gate: false,
                irreversible_effects: &[],
                allowed_tools: &["lens", "edit_in_frame", "verify"],
                cli_subcommands: &["lens", "radar"],
                soul_body: "# Payments B\n",
                skill_body: "# Flow\n",
                references: &[],
            },
        )?;
        let err = validate_bot_packs(tmp.path(), &live, &default_axioms);
        assert!(
            matches!(err, Err(OrcaError::FrameViolation(_))),
            "Axiom 4 must reject overlapping DomainExecutor tier_tags, got {err:?}"
        );
    }

    // Axiom 5: Surface & Progressive Disclosure Completeness (broken references/*.md link in SKILL.md).
    {
        let tmp = TempDir::new()?;
        materialize_pack(
            tmp.path(),
            &PackFixture {
                id: "broken-ref",
                archetype: "domain_executor",
                role_kind: "worker",
                skill_slug: "broken-ref-flow",
                tier_tags: &["api"],
                can_read_held_out: false,
                requires_human_gate: false,
                irreversible_effects: &[],
                allowed_tools: &["lens", "edit_in_frame"],
                cli_subcommands: &["lens"],
                soul_body: "# API Worker\n",
                skill_body: "# Flow\nSee [Runbook](references/missing-guide.md).\n",
                references: &[],
            },
        )?;
        let err = validate_bot_packs(tmp.path(), &live, &default_axioms);
        assert!(
            matches!(err, Err(OrcaError::NotFound(_))),
            "Axiom 5 must reject dangling references/*.md link, got {err:?}"
        );
    }

    Ok(())
}

#[test]
fn v040_gate_3_soft_intent_hygiene_telemetry_and_policy_term_enforcement() -> OrcaResult<()> {
    let live = live_cli_set();
    let default_axioms = PackAxiomPolicy::default();
    let tmp = TempDir::new()?;

    materialize_pack(
        tmp.path(),
        &PackFixture {
            id: "legacy-tone",
            archetype: "domain_executor",
            role_kind: "worker",
            skill_slug: "legacy-tone-flow",
            tier_tags: &["services"],
            can_read_held_out: false,
            requires_human_gate: false,
            irreversible_effects: &[],
            allowed_tools: &["lens", "edit_in_frame"],
            cli_subcommands: &["lens"],
            soul_body: "# Legacy Tone\n- You MUST NEVER write messy code.\n",
            skill_body: "# Flow\nSee [Guide](references/guide.md).\n",
            references: &[("guide.md", "# Guide\nInternal codename: project-zephyr.\n")],
        },
    )?;

    // 1. Soft hygiene check does NOT hard-block, but surfaces an actionable advisory!
    let report = validate_bot_packs(tmp.path(), &live, &default_axioms)?;
    assert_eq!(report.total_packs, 1);
    assert_eq!(report.reference_files_verified, 1);
    assert!(
        report
            .advisories
            .iter()
            .any(|a| a.contains("MUST NEVER")),
        "expected soft hygiene advisory for prose deny-list phrase, got {:?}",
        report.advisories
    );

    // 2. Policy-configured `forbidden_pack_terms` inspects references/*.md as well as SOUL/SKILL!
    let strict_policy = PackAxiomPolicy {
        forbidden_pack_terms: vec!["project-zephyr".to_string()],
        ..PackAxiomPolicy::default()
    };
    let err = validate_bot_packs(tmp.path(), &live, &strict_policy);
    assert!(
        matches!(err, Err(OrcaError::Validation(_))),
        "forbidden_pack_terms must reject leaked project term inside references/*.md, got {err:?}"
    );

    Ok(())
}
