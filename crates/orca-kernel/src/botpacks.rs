use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use orca_types::{
    CapabilityArchetype, OrcaError, OrcaResult, PackAxiomPolicy, RoleKind, ToolName,
    normalize_rel_path,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Default soft advisory line target for `SKILL.md` (emits advisory telemetry, never hard-blocks).
pub const DEFAULT_SKILL_ADVISORY_LINES: usize = 70;

/// Default soft advisory line target for `SOUL.md` (emits advisory telemetry, never hard-blocks).
pub const DEFAULT_SOUL_ADVISORY_LINES: usize = 40;

/// Prose deny-list phrases monitored by soft intent-driven hygiene telemetry (non-blocking).
const PROSE_DENY_LIST_MARKERS: &[&str] = &["MUST NEVER", "DO NOT EVER", "FORBIDDEN TO", "CẤM "];

/// Canonical HTML comment marker prefix embedded in every Control Bot `SOUL.md`.
pub const SOUL_ROLE_MARKER_PREFIX: &str = "<!-- orca-kernel:role=";

/// Canonical HTML comment marker suffix embedded in every Control Bot `SOUL.md`.
pub const SOUL_ROLE_MARKER_SUFFIX: &str = " -->";

/// Formats the canonical role marker embedded in a Control Bot's `SOUL.md`.
pub fn format_role_marker(pack_id: &str) -> String {
    format!("{SOUL_ROLE_MARKER_PREFIX}{pack_id}{SOUL_ROLE_MARKER_SUFFIX}")
}

/// Extracts the `orca-kernel` role identifier from `SOUL.md` (`<!-- orca-kernel:role=<id> -->`).
pub fn parse_role_marker_from_soul(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(SOUL_ROLE_MARKER_PREFIX)
            && let Some(id_raw) = rest.strip_suffix("-->")
        {
            let id = id_raw.trim();
            if !id.is_empty()
                && id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                return Some(id.to_string());
            }
        }
    }
    None
}

/// Typed manifest (`role.json`) for one `orca-kernel` governance bot pack (`~/.orca/kernel/packs/<id>/role.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotPackManifest {
    pub id: String,
    pub display_name: String,
    /// Abstract Capability Archetype (Mechanism).
    pub archetype: CapabilityArchetype,
    pub role_kind: RoleKind,
    /// Native Orca Agent skill directory slug (`skills/<skill_slug>/SKILL.md` + frontmatter `name:`).
    pub skill_slug: String,
    pub tier_tags: Vec<String>,
    pub can_read_held_out: bool,
    pub requires_human_gate: bool,
    /// Positive declaration of any irreversible effects owned by this pack (Axiom 3: requires `requires_human_gate = true`).
    #[serde(default)]
    pub irreversible_effects: Vec<String>,
    pub allowed_mcp_tools: BTreeSet<ToolName>,
    pub cli_subcommands: Vec<String>,
}

/// Machine-readable verification status for all 5 formal Computer Science & OCap axioms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AxiomVerificationSummary {
    /// Axiom 1: `Roles(EditInFrame) ∩ Roles(Admit) = ∅` and non-mutating archetypes hold 0 write tools.
    pub clark_wilson_sod: bool,
    /// Axiom 2: `Roles(EditInFrame) ∩ Roles(ReadHeldOut) = ∅`.
    pub oracle_secrecy: bool,
    /// Axiom 3: `∀ r, irreversible_effects(r) ≠ ∅ ⇒ requires_human_gate(r)`.
    pub irreversible_human_gate: bool,
    /// Axiom 4: Peer `DomainExecutor` packs own pairwise-disjoint `tier_tags`.
    pub domain_tier_disjointness: bool,
    /// Axiom 5: 100% of declared `cli_subcommands` exist on live CLI and all `references/*.md` links resolve.
    pub surface_completeness: bool,
}

/// Summary report emitted by `validate_bot_packs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotPackValidationReport {
    pub packs_dir: String,
    pub validated_packs: Vec<BotPackSummary>,
    pub total_packs: usize,
    pub max_soul_lines_observed: usize,
    pub max_skill_lines_observed: usize,
    pub reference_files_verified: usize,
    pub axiom_checks: AxiomVerificationSummary,
    /// Non-blocking soft-budget & intent-driven hygiene advisories.
    pub advisories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotPackSummary {
    pub id: String,
    pub archetype: CapabilityArchetype,
    pub role_kind: RoleKind,
    pub skill_slug: String,
    pub soul_lines: usize,
    pub skill_lines: usize,
    pub reference_file_count: usize,
    pub mcp_tool_count: usize,
    pub cli_subcommand_count: usize,
    pub irreversible_effect_count: usize,
}

/// Exhaustively validates all discovered native Orca Agent bot packs (`SOUL.md` + `role.json` +
/// `skills/<skill_slug>/SKILL.md` + `references/*.md`) against **5 Formal CS & OCap Axioms**:
/// 1. **Clark-Wilson Separation of Duties:** `Roles(EditInFrame) ∩ Roles(Admit) = ∅` and non-mutating
///    archetypes (`Controller`, `AdversarialVerifier`, `ReliabilitySteward`) never hold `EditInFrame`.
/// 2. **Oracle Secrecy (Bell-LaPadula):** `Roles(EditInFrame) ∩ Roles(ReadHeldOut) = ∅`.
/// 3. **Irreversible Effect Gating:** Every role declaring `irreversible_effects` MUST set `requires_human_gate = true`.
/// 4. **Separation Logic Domain Tier Disjointness:** Peer `DomainExecutor` packs MUST claim pairwise-disjoint `tier_tags`.
/// 5. **Surface & Progressive Disclosure Completeness:** 100% of declared `cli_subcommands` exist on live CLI and
///    all `references/*.md` Markdown links in `SKILL.md` resolve cleanly to non-empty files.
pub fn validate_bot_packs(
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
    let mut reference_files_verified = 0usize;
    let mut domain_tier_owners: BTreeMap<String, String> = BTreeMap::new();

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

        let skill_root = dir.join("skills").join(&manifest.skill_slug);
        let skill_path = skill_root.join("SKILL.md");
        if !skill_path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "missing native Orca skill file for '{pack_id}': {}",
                skill_path.display()
            )));
        }

        let archetype = manifest.archetype;
        let has_edit = manifest.allowed_mcp_tools.contains(&ToolName::EditInFrame);
        let has_admit = manifest.allowed_mcp_tools.contains(&ToolName::Admit);

        // Axiom 1 (Clark-Wilson Separation of Duties + Non-Mutating Archetype Isolation):
        if (!archetype.is_mutating()
            || matches!(
                manifest.role_kind,
                RoleKind::Coordinator | RoleKind::Auditor | RoleKind::Planner
            ))
            && has_edit
        {
            return Err(OrcaError::CapabilityViolation(format!(
                "bot pack '{pack_id}' (archetype={archetype:?}, role_kind={:?}) is non-mutating and MUST NOT possess EditInFrame",
                manifest.role_kind
            )));
        }
        if axioms.enforce_clark_wilson_sod && has_edit && has_admit {
            return Err(OrcaError::CapabilityViolation(format!(
                "Axiom 1 (Clark-Wilson SoD) violation in bot pack '{pack_id}': a role MUST NOT possess both EditInFrame and Admit"
            )));
        }
        if axioms.enforce_clark_wilson_sod
            && (archetype.is_mutating() || manifest.role_kind == RoleKind::Worker)
            && has_admit
        {
            return Err(OrcaError::CapabilityViolation(format!(
                "Axiom 1 (Clark-Wilson SoD) violation in mutating pack '{pack_id}': mutating roles MUST NOT possess Admit capability"
            )));
        }

        // Axiom 2 (Oracle Secrecy / Bell-LaPadula): Roles(EditInFrame) ∩ Roles(ReadHeldOut) = ∅.
        if axioms.enforce_oracle_secrecy
            && (has_edit || archetype.is_mutating() || manifest.role_kind == RoleKind::Worker)
            && manifest.can_read_held_out
        {
            return Err(OrcaError::CapabilityViolation(format!(
                "Axiom 2 (Oracle Secrecy) violation in bot pack '{pack_id}': mutating/worker role MUST NOT have read access to held_out_tests"
            )));
        }

        // Axiom 3 (Irreversible Effect Gating): ∀ c, Irreversible(c) ⇒ RequiresHumanGate(c).
        if axioms.enforce_irreversible_human_gate
            && !manifest.irreversible_effects.is_empty()
            && !manifest.requires_human_gate
        {
            return Err(OrcaError::CapabilityViolation(format!(
                "Axiom 3 (Irreversible Effect Gating) violation in bot pack '{pack_id}': declares irreversible_effects {:?} without requires_human_gate = true",
                manifest.irreversible_effects
            )));
        }

        // Axiom 4 (Separation Logic Disjointness across peer DomainExecutors):
        if axioms.enforce_domain_tier_disjointness
            && archetype == CapabilityArchetype::DomainExecutor
        {
            for raw_tag in &manifest.tier_tags {
                let tag = raw_tag.trim().to_ascii_lowercase();
                if tag.is_empty() {
                    return Err(OrcaError::Validation(format!(
                        "bot pack '{pack_id}' contains an empty tier_tag"
                    )));
                }
                if let Some(prev_owner) = domain_tier_owners.insert(tag.clone(), pack_id.clone())
                    && prev_owner != *pack_id
                {
                    return Err(OrcaError::FrameViolation(format!(
                        "Axiom 4 (Separation Logic Disjointness) violation: peer DomainExecutors '{prev_owner}' and '{pack_id}' both claim tier_tag '{tag}'"
                    )));
                }
            }
        }

        // Axiom 5A (Live CLI Surface Completeness): 0 dead/ghost subcommands allowed!
        if axioms.enforce_surface_completeness {
            for subcmd in &manifest.cli_subcommands {
                if !live_cli_subcommands.contains(subcmd) {
                    return Err(OrcaError::Validation(format!(
                        "Axiom 5 (Surface Completeness) violation: bot pack '{pack_id}' references unknown orca-kernel CLI subcommand '{subcmd}'"
                    )));
                }
            }
        }

        let soul_text = fs::read_to_string(&soul_path)?;
        let soul_lines = soul_text.lines().count();
        if soul_lines == 0 {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' SOUL.md must be non-empty"
            )));
        }
        match parse_role_marker_from_soul(&soul_text) {
            Some(found) if found == *pack_id => {}
            Some(found) => {
                return Err(OrcaError::Validation(format!(
                    "bot pack '{pack_id}' SOUL.md role marker '{found}' does not match pack id '{pack_id}' (expected '{}')",
                    format_role_marker(pack_id)
                )));
            }
            None => {
                return Err(OrcaError::Validation(format!(
                    "bot pack '{pack_id}' SOUL.md missing canonical role marker '{}'",
                    format_role_marker(pack_id)
                )));
            }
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

        // Axiom 5B (Progressive Disclosure Reference Integrity): verify every `(references/...)` link in SKILL.md!
        let ref_links = extract_reference_links(&skill_text);
        let mut pack_ref_files = BTreeSet::new();
        if axioms.enforce_surface_completeness {
            for rel_ref in &ref_links {
                let norm = normalize_rel_path(rel_ref)?;
                let full_ref = skill_root.join(&norm);
                if !full_ref.is_file() {
                    return Err(OrcaError::NotFound(format!(
                        "Axiom 5 (Surface Completeness) violation: bot pack '{pack_id}' SKILL.md links to missing reference '{}'",
                        full_ref.display()
                    )));
                }
                let ref_body = fs::read_to_string(&full_ref)?;
                if ref_body.trim().is_empty() {
                    return Err(OrcaError::Validation(format!(
                        "bot pack '{pack_id}' reference file '{}' must be non-empty",
                        full_ref.display()
                    )));
                }
                check_forbidden_terms(&ref_body, pack_id, &norm, &axioms.forbidden_pack_terms)?;
                pack_ref_files.insert(norm);
            }
        }
        // Also count any additional `.md` files present under `skills/<slug>/references/` and verify forbidden terms.
        let refs_dir = skill_root.join("references");
        if refs_dir.is_dir() {
            for entry in fs::read_dir(&refs_dir)? {
                let entry = entry?;
                let p = entry.path();
                if p.is_file() {
                    let rel_name = format!(
                        "references/{}",
                        p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()
                    );
                    if !pack_ref_files.contains(&rel_name) {
                        let ref_body = fs::read_to_string(&p)?;
                        check_forbidden_terms(
                            &ref_body,
                            pack_id,
                            &rel_name,
                            &axioms.forbidden_pack_terms,
                        )?;
                        pack_ref_files.insert(rel_name);
                    }
                }
            }
        }
        let pack_ref_count = pack_ref_files.len();
        reference_files_verified += pack_ref_count;

        // Soft Intent-Driven Hygiene telemetry (non-blocking).
        if axioms.check_intent_driven_hygiene {
            collect_hygiene_advisories(&soul_text, pack_id, "SOUL.md", &mut advisories);
            collect_hygiene_advisories(&skill_text, pack_id, "SKILL.md", &mut advisories);
        }

        // Optional policy-configured forbidden pack terms (e.g. preventing project pollution in global packs).
        check_forbidden_terms(&soul_text, pack_id, "SOUL.md", &axioms.forbidden_pack_terms)?;
        check_forbidden_terms(&skill_text, pack_id, "SKILL.md", &axioms.forbidden_pack_terms)?;

        validated_packs.push(BotPackSummary {
            id: manifest.id,
            archetype,
            role_kind: manifest.role_kind,
            skill_slug: manifest.skill_slug,
            soul_lines,
            skill_lines,
            reference_file_count: pack_ref_count,
            mcp_tool_count: manifest.allowed_mcp_tools.len(),
            cli_subcommand_count: manifest.cli_subcommands.len(),
            irreversible_effect_count: manifest.irreversible_effects.len(),
        });
    }

    Ok(BotPackValidationReport {
        packs_dir: packs_dir.display().to_string(),
        total_packs: validated_packs.len(),
        validated_packs,
        max_soul_lines_observed,
        max_skill_lines_observed,
        reference_files_verified,
        axiom_checks: AxiomVerificationSummary {
            clark_wilson_sod: axioms.enforce_clark_wilson_sod,
            oracle_secrecy: axioms.enforce_oracle_secrecy,
            irreversible_human_gate: axioms.enforce_irreversible_human_gate,
            domain_tier_disjointness: axioms.enforce_domain_tier_disjointness,
            surface_completeness: axioms.enforce_surface_completeness,
        },
        advisories,
    })
}

fn collect_hygiene_advisories(text: &str, pack_id: &str, file_label: &str, advisories: &mut Vec<String>) {
    for marker in PROSE_DENY_LIST_MARKERS {
        if text.contains(marker) {
            advisories.push(format!(
                "bot pack '{pack_id}' {file_label} contains prose deny-list phrase '{marker}' (prefer positive capability grants & intent-driven framing)"
            ));
        }
    }
}

fn check_forbidden_terms(
    text: &str,
    pack_id: &str,
    file_label: &str,
    forbidden_terms: &[String],
) -> OrcaResult<()> {
    if forbidden_terms.is_empty() {
        return Ok(());
    }
    let lower = text.to_ascii_lowercase();
    for term in forbidden_terms {
        let needle = term.trim().to_ascii_lowercase();
        if !needle.is_empty() && lower.contains(&needle) {
            return Err(OrcaError::Validation(format!(
                "bot pack '{pack_id}' {file_label} contains policy-forbidden term '{term}'"
            )));
        }
    }
    Ok(())
}

/// Extracts relative `(references/...)` Markdown link targets from `SKILL.md`.
fn extract_reference_links(markdown: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut rest = markdown;
    while let Some(idx) = rest.find("(references/") {
        let after_open = &rest[idx + 1..];
        if let Some(close_idx) = after_open.find(')') {
            let candidate = after_open[..close_idx].trim();
            if !candidate.is_empty() && !candidate.contains(char::is_whitespace) {
                links.push(candidate.to_string());
            }
            rest = &after_open[close_idx + 1..];
        } else {
            break;
        }
    }
    links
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
