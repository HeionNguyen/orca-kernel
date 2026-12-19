use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use orca_types::{OrcaError, OrcaResult, PackAxiomPolicy, RoleKind, ToolName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Default soft advisory line target for `SKILL.md` (emits advisory telemetry, never hard-blocks).
pub const DEFAULT_SKILL_ADVISORY_LINES: usize = 70;

/// Default soft advisory line target for `SOUL.md` (emits advisory telemetry, never hard-blocks).
pub const DEFAULT_SOUL_ADVISORY_LINES: usize = 40;

/// Typed manifest (`role.json`) for one native Orca Agent bot pack (`~/.orca/bots/<id>/role.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotPackManifest {
    pub id: String,
    pub display_name: String,
    pub role_kind: RoleKind,
    /// Native Orca Agent skill directory slug (`skills/<skill_slug>/SKILL.md` + frontmatter `name:`).
    pub skill_slug: String,
    pub tier_tags: Vec<String>,
    pub can_read_held_out: bool,
    pub requires_human_gate: bool,
    pub allowed_mcp_tools: BTreeSet<ToolName>,
    pub cli_subcommands: Vec<String>,
    pub max_push_capsule_lines: usize,
}

/// Summary report emitted by `validate_bot_packs` / `validate_bot_packs_with_policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotPackValidationReport {
    pub packs_dir: String,
    pub validated_packs: Vec<BotPackSummary>,
    pub total_packs: usize,
    pub max_soul_lines_observed: usize,
    pub max_skill_lines_observed: usize,
    /// Non-blocking soft-budget telemetry advisories (e.g. `SOUL.md` / `SKILL.md` above advisory target).
    pub advisories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotPackSummary {
    pub id: String,
    pub role_kind: RoleKind,
    pub skill_slug: String,
    pub soul_lines: usize,
    pub skill_lines: usize,
    pub mcp_tool_count: usize,
    pub cli_subcommand_count: usize,
}

/// Validates all dynamically discovered native Orca Agent bot packs in `packs_dir` using
/// the neutral repo-agnostic `PackAxiomPolicy::default()` (ZERO hardcoded bot names!).
pub fn validate_bot_packs(
    packs_dir: &Path,
    live_cli_subcommands: &BTreeSet<String>,
) -> OrcaResult<BotPackValidationReport> {
    validate_bot_packs_with_policy(packs_dir, live_cli_subcommands, &PackAxiomPolicy::default())
}

/// Exhaustively validates all discovered native Orca Agent bot packs (`SOUL.md` + `role.json` +
/// `skills/<skill_slug>/SKILL.md`) against formal Computer Science & OCap structural axioms:
/// 1. Dynamic directory discovery (works for 2-bot, 3-bot, 6-bot, or N-bot custom topologies).
///    If `axioms.required_roles` is non-empty, verifies every required role ID is present.
/// 2. Non-empty native `SOUL.md` (`>= 1` line) and native `skills/<skill_slug>/SKILL.md` with valid
///    YAML frontmatter (`name: <skill_slug>` + non-empty `description:`), rejecting legacy flat `SKILL.md`.
/// 3. Formal OCap structural axioms (ZERO hardcoded bot-name branches!):
///    - Non-mutating `RoleKind` (`Coordinator | Auditor | Planner`) MUST NOT hold `EditInFrame`.
///    - Clark-Wilson Separation of Duties (`enforce_clark_wilson_sod`):
///      `Roles(EditInFrame) ∩ Roles(Admit) = ∅`.
///    - Oracle Secrecy (`enforce_oracle_secrecy`):
///      `Roles(EditInFrame) ∩ Roles(can_read_held_out) = ∅`.
/// 4. 100% of declared `cli_subcommands` exist in `live_cli_subcommands` (0 ghost commands).
/// 5. Soft advisory telemetry for `SOUL.md` / `SKILL.md` line counts (non-blocking).
pub fn validate_bot_packs_with_policy(
    packs_dir: &Path,
    live_cli_subcommands: &BTreeSet<String>,
    axioms: &PackAxiomPolicy,
) -> OrcaResult<BotPackValidationReport> {
    if !packs_dir.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "bot packs directory does not exist: {}",
            packs_dir.display()
        )));
    }

    let mut discovered: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in fs::read_dir(packs_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name_os) = path.file_name() else {
            continue;
        };
        let pack_id = name_os.to_string_lossy().to_string();
        if pack_id.starts_with('.') {
            continue;
        }
        let has_role = path.join("role.json").is_file();
        let has_soul = path.join("SOUL.md").is_file();
        let has_skills = path.join("skills").is_dir();
        if !has_role && (has_soul || has_skills) {
            return Err(OrcaError::NotFound(format!(
                "missing role.json for bot pack '{pack_id}': {}",
                path.join("role.json").display()
            )));
        }
        if has_role {
            discovered.insert(pack_id, path);
        }
    }

    if discovered.is_empty() {
        return Err(OrcaError::NotFound(format!(
            "no bot packs (subdirectories containing role.json) found in {}",
            packs_dir.display()
        )));
    }

    for req_role in &axioms.required_roles {
        if !discovered.contains_key(req_role) {
            return Err(OrcaError::NotFound(format!(
                "required bot pack '{req_role}' (from policy pack_axioms.required_roles) is missing in {}",
                packs_dir.display()
            )));
        }
    }

    let mut validated_packs = Vec::with_capacity(discovered.len());
    let mut advisories = Vec::new();
    let mut max_soul_lines_observed = 0usize;
    let mut max_skill_lines_observed = 0usize;

    for (pack_id, dir) in &discovered {
        let role_path = dir.join("role.json");
        let soul_path = dir.join("SOUL.md");
        let legacy_flat_skill = dir.join("SKILL.md");

        if !soul_path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "missing native Orca SOUL.md for bot pack '{pack_id}': {}",
                soul_path.display()
            )));
        }
        if legacy_flat_skill.exists() {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' contains legacy flat SKILL.md; native Orca requires skills/<skill_slug>/SKILL.md"
            )));
        }

        let manifest: BotPackManifest = serde_json::from_str(&fs::read_to_string(&role_path)?)?;
        if manifest.id != *pack_id {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' role.json has mismatched id '{}'",
                manifest.id
            )));
        }
        validate_slug(&manifest.skill_slug)?;

        let skill_path = dir
            .join("skills")
            .join(&manifest.skill_slug)
            .join("SKILL.md");
        if !skill_path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "missing native Orca skill file for '{pack_id}': {}",
                skill_path.display()
            )));
        }

        // Formal OCap & Information-Flow Axioms (100% structural — ZERO name-based special cases!):
        let has_edit = manifest.allowed_mcp_tools.contains(&ToolName::EditInFrame);
        let has_admit = manifest.allowed_mcp_tools.contains(&ToolName::Admit);

        // Axiom 1: Non-mutating RoleKinds (Coordinator, Auditor, Planner) MUST NOT hold EditInFrame.
        if matches!(
            manifest.role_kind,
            RoleKind::Coordinator | RoleKind::Auditor | RoleKind::Planner
        ) && has_edit
        {
            return Err(OrcaError::CapabilityViolation(format!(
                "bot pack '{pack_id}' ({:?}) is a non-mutating role_kind and MUST NOT possess EditInFrame",
                manifest.role_kind
            )));
        }

        // Axiom 2 (Clark-Wilson Separation of Duties): Roles(EditInFrame) ∩ Roles(Admit) = ∅.
        if axioms.enforce_clark_wilson_sod && has_edit && has_admit {
            return Err(OrcaError::CapabilityViolation(format!(
                "Clark-Wilson SoD violation in bot pack '{pack_id}': a role MUST NOT possess both EditInFrame and Admit"
            )));
        }
        if axioms.enforce_clark_wilson_sod
            && manifest.role_kind == RoleKind::Worker
            && has_admit
        {
            return Err(OrcaError::CapabilityViolation(format!(
                "Clark-Wilson SoD violation in worker bot pack '{pack_id}': Worker MUST NOT possess Admit capability"
            )));
        }

        // Axiom 3 (Oracle Secrecy / Bell-LaPadula): Roles(EditInFrame) ∩ Roles(ReadHeldOut) = ∅.
        if axioms.enforce_oracle_secrecy && (has_edit || manifest.role_kind == RoleKind::Worker) && manifest.can_read_held_out {
            return Err(OrcaError::CapabilityViolation(format!(
                "Oracle Secrecy violation in bot pack '{pack_id}': a mutating/worker role MUST NOT have read access to held_out_tests"
            )));
        }

        if manifest.max_push_capsule_lines == 0 {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' max_push_capsule_lines must be > 0"
            )));
        }

        // Exhaustive CLI existence check: 0 dead/missing subcommands allowed!
        for subcmd in &manifest.cli_subcommands {
            if !live_cli_subcommands.contains(subcmd) {
                return Err(OrcaError::Validation(format!(
                    "bot pack '{pack_id}' references unknown orca-kernel CLI subcommand '{subcmd}'"
                )));
            }
        }

        let soul_text = fs::read_to_string(&soul_path)?;
        let soul_lines = soul_text.lines().count();
        if soul_lines == 0 {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' SOUL.md must be non-empty"
            )));
        }
        if axioms.soul_advisory_lines > 0 && soul_lines > axioms.soul_advisory_lines {
            advisories.push(format!(
                "bot pack '{pack_id}' SOUL.md has {soul_lines} lines (soft advisory target: <= {})",
                axioms.soul_advisory_lines
            ));
        }
        max_soul_lines_observed = max_soul_lines_observed.max(soul_lines);

        let skill_text = fs::read_to_string(&skill_path)?;
        validate_skill_frontmatter(&skill_text, &manifest.skill_slug, pack_id)?;
        let skill_lines = skill_text.lines().count();
        if skill_lines == 0 {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' SKILL.md must be non-empty"
            )));
        }
        if axioms.skill_advisory_lines > 0 && skill_lines > axioms.skill_advisory_lines {
            advisories.push(format!(
                "bot pack '{pack_id}' SKILL.md has {skill_lines} lines (soft advisory target: <= {})",
                axioms.skill_advisory_lines
            ));
        }
        max_skill_lines_observed = max_skill_lines_observed.max(skill_lines);

        validated_packs.push(BotPackSummary {
            id: manifest.id,
            role_kind: manifest.role_kind,
            skill_slug: manifest.skill_slug,
            soul_lines,
            skill_lines,
            mcp_tool_count: manifest.allowed_mcp_tools.len(),
            cli_subcommand_count: manifest.cli_subcommands.len(),
        });
    }

    Ok(BotPackValidationReport {
        packs_dir: packs_dir.display().to_string(),
        total_packs: validated_packs.len(),
        validated_packs,
        max_soul_lines_observed,
        max_skill_lines_observed,
        advisories,
    })
}

fn validate_slug(slug: &str) -> OrcaResult<()> {
    if slug.is_empty()
        || !slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(OrcaError::Validation(format!(
            "invalid skill_slug '{slug}': must be non-empty lowercase kebab-case [a-z0-9-]"
        )));
    }
    Ok(())
}

/// Enforces native Orca Agent `SKILL.md` YAML frontmatter (`name: <skill_slug>` + non-empty `description:`).
fn validate_skill_frontmatter(text: &str, expected_slug: &str, pack_id: &str) -> OrcaResult<()> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("---") {
        return Err(OrcaError::Validation(format!(
            "bot pack '{pack_id}' SKILL.md missing opening YAML frontmatter '---'"
        )));
    }
    let mut found_name: Option<String> = None;
    let mut found_desc: Option<String> = None;
    let mut closed = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed == "---" {
            closed = true;
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("name:") {
            found_name = Some(rest.trim().trim_matches('"').trim_matches('\'').to_string());
        } else if let Some(rest) = trimmed.strip_prefix("description:") {
            found_desc = Some(rest.trim().trim_matches('"').trim_matches('\'').to_string());
        }
    }
    if !closed {
        return Err(OrcaError::Validation(format!(
            "bot pack '{pack_id}' SKILL.md YAML frontmatter missing closing '---'"
        )));
    }
    if found_name.as_deref() != Some(expected_slug) {
        return Err(OrcaError::Validation(format!(
            "bot pack '{pack_id}' SKILL.md frontmatter name ({found_name:?}) must match skill_slug '{expected_slug}'"
        )));
    }
    if found_desc.as_deref().is_none_or(|d| d.len() < 10) {
        return Err(OrcaError::Validation(format!(
            "bot pack '{pack_id}' SKILL.md frontmatter requires a non-empty description"
        )));
    }
    Ok(())
}
