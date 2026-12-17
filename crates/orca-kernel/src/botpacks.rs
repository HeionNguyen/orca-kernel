use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use orca_types::{OrcaError, OrcaResult, RoleKind, ToolName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Canonical 6-bot roster for the `orca-nextgen` native Orca Agent architecture.
pub const CANONICAL_BOT_PACKS: &[&str] = &["lead", "core", "backend", "frontend", "audit", "ops"];

/// Maximum allowed line length for a minimalist next-gen `SKILL.md` (95% of law lives in the Rust kernel!).
pub const MAX_SKILL_LINES: usize = 70;

/// Maximum allowed line length for a concise native Orca Agent `SOUL.md`.
pub const MAX_SOUL_LINES: usize = 40;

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

/// Summary report emitted by `validate_bot_packs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotPackValidationReport {
    pub packs_dir: String,
    pub validated_packs: Vec<BotPackSummary>,
    pub total_packs: usize,
    pub max_soul_lines_observed: usize,
    pub max_skill_lines_observed: usize,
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

/// Exhaustively validates all 6 native Orca Agent bot packs (`SOUL.md` + `role.json` + `skills/<skill_slug>/SKILL.md`):
/// 1. Presence of all 6 canonical packs (`lead`, `core`, `backend`, `frontend`, `audit`, `ops`).
/// 2. Concise native `SOUL.md` (`1..=40` lines).
/// 3. Typed `role.json` with valid `skill_slug`, least-privilege OCap invariants (`lead`/`audit`/`ops`
///    CANNOT hold `EditInFrame`; `Worker` CANNOT hold `Admit` or `can_read_held_out = true`).
/// 4. Native Orca skill path `skills/<skill_slug>/SKILL.md` with valid YAML frontmatter
///    (`name: <skill_slug>` matching directory slug + non-empty `description:`) and `<= 70` lines.
/// 5. 100% of declared `cli_subcommands` exist in `live_cli_subcommands` (0 drift!).
pub fn validate_bot_packs(
    packs_dir: &Path,
    live_cli_subcommands: &BTreeSet<String>,
) -> OrcaResult<BotPackValidationReport> {
    if !packs_dir.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "bot packs directory does not exist: {}",
            packs_dir.display()
        )));
    }

    let mut validated_packs = Vec::with_capacity(CANONICAL_BOT_PACKS.len());
    let mut max_soul_lines_observed = 0usize;
    let mut max_skill_lines_observed = 0usize;

    for &pack_id in CANONICAL_BOT_PACKS {
        let dir = packs_dir.join(pack_id);
        let role_path = dir.join("role.json");
        let soul_path = dir.join("SOUL.md");
        let legacy_flat_skill = dir.join("SKILL.md");

        if !role_path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "missing role.json for bot pack '{pack_id}': {}",
                role_path.display()
            )));
        }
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
        if manifest.id != pack_id {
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

        // Enforce strict OCap least-privilege invariants!
        let is_read_only_role = matches!(pack_id, "lead" | "audit" | "ops")
            || matches!(manifest.role_kind, RoleKind::Auditor | RoleKind::Planner);
        if is_read_only_role && manifest.allowed_mcp_tools.contains(&ToolName::EditInFrame) {
            return Err(OrcaError::CapabilityViolation(format!(
                "bot pack '{pack_id}' is non-mutating and MUST NOT possess EditInFrame"
            )));
        }
        if manifest.role_kind == RoleKind::Worker {
            if manifest.allowed_mcp_tools.contains(&ToolName::Admit) {
                return Err(OrcaError::CapabilityViolation(format!(
                    "worker bot pack '{pack_id}' MUST NOT possess Admit capability"
                )));
            }
            if manifest.can_read_held_out {
                return Err(OrcaError::CapabilityViolation(format!(
                    "worker bot pack '{pack_id}' MUST NOT have read access to held_out_tests"
                )));
            }
        }
        if pack_id == "ops" && !manifest.requires_human_gate {
            return Err(OrcaError::CapabilityViolation(
                "ops bot pack MUST require Human Gate for destructive maintenance".to_string(),
            ));
        }
        if manifest.max_push_capsule_lines > orca_types::MAX_PUSH_CAPSULE_LINES {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' max_push_capsule_lines ({}) exceeds hard ceiling ({})",
                manifest.max_push_capsule_lines,
                orca_types::MAX_PUSH_CAPSULE_LINES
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
        if soul_lines == 0 || soul_lines > MAX_SOUL_LINES {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' SOUL.md must be 1..={MAX_SOUL_LINES} lines (got {soul_lines})"
            )));
        }
        max_soul_lines_observed = max_soul_lines_observed.max(soul_lines);

        let skill_text = fs::read_to_string(&skill_path)?;
        validate_skill_frontmatter(&skill_text, &manifest.skill_slug, pack_id)?;
        let skill_lines = skill_text.lines().count();
        if skill_lines == 0 || skill_lines > MAX_SKILL_LINES {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' SKILL.md must be 1..={MAX_SKILL_LINES} lines (got {skill_lines})"
            )));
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
