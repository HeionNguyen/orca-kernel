use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use orca_types::{DEFAULT_KERNEL_HOME_REL, OrcaError, OrcaResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::botpacks::{BotPackManifest, format_role_marker, parse_role_marker_from_soul};
use crate::skills::install_worker_skill_stub;

/// Prefix owned exclusively by `orca-kernel` inside `<botHome>/skills/`.
pub const KERNEL_BOT_SKILL_DIR_PREFIX: &str = "orca-kernel-";

#[derive(Debug, Deserialize)]
struct MinimalOrcaBotJson {
    id: String,
    name: String,
}

/// Discovered native StablyAI Orca bot home directory read strictly from `<folder>/bot.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OrcaBotHomeInfo {
    pub folder_name: String,
    pub folder_path: PathBuf,
    pub id: String,
    pub name: String,
}

/// Options governing surgical synchronization from `~/.orca/kernel/packs/` into UI-created `~/.orca/bots/<folder>/`.
#[derive(Debug, Clone)]
pub struct SyncBotsOptions {
    pub packs_dir: PathBuf,
    pub orca_bots_dir: PathBuf,
    /// Optional explicit `<role>=<bot name | id | folder>` overrides.
    pub role_mappings: BTreeMap<String, String>,
    /// Optional path for the single Universal Worker Skill stub (`~/.agents/skills/orca-kernel-worker`).
    pub worker_skill_dir: Option<PathBuf>,
    /// When `true`, validates mappings and prints the exact plan without writing any files.
    pub dry_run: bool,
}

/// Per-bot surgical sync record emitted by `sync_orca_bots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotSyncPlanItem {
    pub role: String,
    pub bot_id: String,
    pub bot_name: String,
    pub bot_folder: String,
    pub soul_target: String,
    pub skill_dir_target: String,
    pub removed_stale_kernel_skill_dirs: Vec<String>,
}

/// Machine-readable report returned by `sync_orca_bots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SyncBotsReport {
    pub packs_dir: String,
    pub orca_bots_dir: String,
    pub dry_run: bool,
    pub synced_bots: Vec<BotSyncPlanItem>,
    pub worker_skill_path: Option<String>,
}

/// Resolves the default `orca-kernel` governance packs directory (`$ORCA_KERNEL_HOME/packs` or `~/.orca/kernel/packs`).
pub fn default_kernel_packs_dir() -> OrcaResult<PathBuf> {
    if let Some(custom) = std::env::var_os("ORCA_KERNEL_HOME")
        && !custom.is_empty()
    {
        return Ok(PathBuf::from(custom).join("packs"));
    }
    Ok(user_home_dir()?.join(DEFAULT_KERNEL_HOME_REL).join("packs"))
}

/// Resolves the default native StablyAI Orca bots root (`$ORCA_HOME/bots` or `~/.orca/bots`).
pub fn default_orca_bots_dir() -> OrcaResult<PathBuf> {
    if let Some(custom) = std::env::var_os("ORCA_HOME")
        && !custom.is_empty()
    {
        return Ok(PathBuf::from(custom).join("bots"));
    }
    Ok(user_home_dir()?.join(".orca").join("bots"))
}

fn user_home_dir() -> OrcaResult<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            OrcaError::Validation(
                "unable to determine user home directory (HOME/USERPROFILE unset)".to_string(),
            )
        })
}

/// Read-only scan of `<orca_bots_dir>/*/bot.json` discovering existing UI-created StablyAI Orca bots.
///
/// Directories lacking a valid `bot.json` (with non-empty string `id` and `name`) are silently skipped
/// so `sync_orca_bots` NEVER touches orphan folders or creates bots behind StablyAI Orca's back.
pub fn discover_orca_bot_homes(orca_bots_dir: &Path) -> OrcaResult<Vec<OrcaBotHomeInfo>> {
    if !orca_bots_dir.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "StablyAI Orca bots directory does not exist: {} (create your 6 Control Bots in Orca UI first)",
            orca_bots_dir.display()
        )));
    }
    let mut bots = Vec::new();
    for entry in fs::read_dir(orca_bots_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(folder_name) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        if folder_name.starts_with('.') {
            continue;
        }
        let bot_json_path = path.join("bot.json");
        if !bot_json_path.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&bot_json_path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<MinimalOrcaBotJson>(&raw) else {
            continue;
        };
        if parsed.id.trim().is_empty() || parsed.name.trim().is_empty() {
            continue;
        }
        bots.push(OrcaBotHomeInfo {
            folder_name,
            folder_path: path,
            id: parsed.id,
            name: parsed.name,
        });
    }
    bots.sort_by(|a, b| a.folder_name.cmp(&b.folder_name));
    Ok(bots)
}

#[derive(Debug)]
struct PackSource {
    role: String,
    soul_bytes: String,
    skill_md_rewritten: String,
    references_dir: Option<PathBuf>,
}

/// Surgically synchronizes `SOUL.md` (Mode S1: full atomic overwrite) and `skills/orca-kernel-<role>/`
/// from `opts.packs_dir` into existing UI-created StablyAI Orca bots under `opts.orca_bots_dir`.
///
/// Strictly read-only on `bot.json`; NEVER modifies or deletes `AGENTS.md`, `CLAUDE.md`, `MEMORY.md`,
/// `memory/`, `.orca/bot-tools.json`, `.agents/`, `.claude/`, or user-owned skills outside `orca-kernel-*`.
pub fn sync_orca_bots(opts: &SyncBotsOptions) -> OrcaResult<SyncBotsReport> {
    let packs = load_pack_sources(&opts.packs_dir)?;

    // Reject unknown `--map <role>=...` keys upfront so typos never go unnoticed.
    let known_roles: BTreeSet<&str> = packs.iter().map(|p| p.role.as_str()).collect();
    for mapped_role in opts.role_mappings.keys() {
        if !known_roles.contains(mapped_role.as_str()) {
            return Err(OrcaError::Validation(format!(
                "--map references unknown pack role '{mapped_role}': available roles are [{}]",
                known_roles.iter().copied().collect::<Vec<_>>().join(", ")
            )));
        }
    }

    let discovered_bots = discover_orca_bot_homes(&opts.orca_bots_dir)?;

    let mut matched_pairs: Vec<(&PackSource, &OrcaBotHomeInfo)> = Vec::with_capacity(packs.len());
    let mut claimed_folders: BTreeMap<String, String> = BTreeMap::new();

    for pack in &packs {
        let explicit = opts.role_mappings.get(&pack.role).map(String::as_str);
        let bot = resolve_bot_for_role(&pack.role, explicit, &discovered_bots)?;
        if let Some(prev_role) = claimed_folders.insert(bot.folder_name.clone(), pack.role.clone())
        {
            return Err(OrcaError::Validation(format!(
                "bot '{}' (folder '{}') was matched by both roles '{prev_role}' and '{}'; disambiguate with --map <role>=<bot-name>",
                bot.name, bot.folder_name, pack.role
            )));
        }
        matched_pairs.push((pack, bot));
    }

    let mut synced_bots = Vec::with_capacity(matched_pairs.len());
    for (pack, bot) in matched_pairs {
        let target_skill_dir_name = format!("{KERNEL_BOT_SKILL_DIR_PREFIX}{}", pack.role);
        let soul_target = bot.folder_path.join("SOUL.md");
        let skills_root = bot.folder_path.join("skills");
        let skill_dir_target = skills_root.join(&target_skill_dir_name);
        let stale_dirs = list_stale_kernel_skill_dirs(&skills_root, &target_skill_dir_name)?;

        if !opts.dry_run {
            // Fail-closed guard immediately before writing: confirm bot.json still exists.
            if !bot.folder_path.join("bot.json").is_file() {
                return Err(OrcaError::NotFound(format!(
                    "refusing to write into {}: missing bot.json (bot must be created in StablyAI Orca UI)",
                    bot.folder_path.display()
                )));
            }
            atomic_write_file(&soul_target, pack.soul_bytes.as_bytes())?;
            sync_surgical_skill_dir(
                &skills_root,
                &target_skill_dir_name,
                &pack.skill_md_rewritten,
                pack.references_dir.as_deref(),
                &stale_dirs,
            )?;
        }

        synced_bots.push(BotSyncPlanItem {
            role: pack.role.clone(),
            bot_id: bot.id.clone(),
            bot_name: bot.name.clone(),
            bot_folder: bot.folder_path.display().to_string(),
            soul_target: soul_target.display().to_string(),
            skill_dir_target: skill_dir_target.display().to_string(),
            removed_stale_kernel_skill_dirs: stale_dirs,
        });
    }

    let worker_skill_path = match &opts.worker_skill_dir {
        Some(dir) if !opts.dry_run => {
            Some(install_worker_skill_stub(dir)?.display().to_string())
        }
        Some(dir) => Some(dir.join("SKILL.md").display().to_string()),
        None => None,
    };

    Ok(SyncBotsReport {
        packs_dir: opts.packs_dir.display().to_string(),
        orca_bots_dir: opts.orca_bots_dir.display().to_string(),
        dry_run: opts.dry_run,
        synced_bots,
        worker_skill_path,
    })
}

fn load_pack_sources(packs_dir: &Path) -> OrcaResult<Vec<PackSource>> {
    if !packs_dir.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "kernel packs directory does not exist: {}",
            packs_dir.display()
        )));
    }
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(packs_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        if !name.starts_with('.') && path.join("role.json").is_file() {
            dirs.push((name, path));
        }
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    if dirs.is_empty() {
        return Err(OrcaError::NotFound(format!(
            "no kernel packs containing role.json found in {}",
            packs_dir.display()
        )));
    }

    let mut packs = Vec::with_capacity(dirs.len());
    for (role, dir) in dirs {
        let manifest: BotPackManifest =
            serde_json::from_str(&fs::read_to_string(dir.join("role.json"))?)?;
        if manifest.id != role {
            return Err(OrcaError::Validation(format!(
                "pack '{role}' role.json has mismatched id '{}'",
                manifest.id
            )));
        }
        let soul_bytes = fs::read_to_string(dir.join("SOUL.md"))?;
        if parse_role_marker_from_soul(&soul_bytes).as_deref() != Some(role.as_str()) {
            return Err(OrcaError::Validation(format!(
                "pack '{role}' SOUL.md missing canonical role marker '{}'",
                format_role_marker(&role)
            )));
        }
        let skill_dir = dir.join("skills").join(&manifest.skill_slug);
        let raw_skill_md = fs::read_to_string(skill_dir.join("SKILL.md"))?;
        let target_skill_name = format!("{KERNEL_BOT_SKILL_DIR_PREFIX}{role}");
        let skill_md_rewritten = rewrite_skill_frontmatter_name(&raw_skill_md, &target_skill_name)?;
        let refs_candidate = skill_dir.join("references");
        let references_dir = refs_candidate.is_dir().then_some(refs_candidate);

        packs.push(PackSource {
            role,
            soul_bytes,
            skill_md_rewritten,
            references_dir,
        });
    }
    Ok(packs)
}

fn resolve_bot_for_role<'a>(
    role: &str,
    explicit_selector: Option<&str>,
    discovered: &'a [OrcaBotHomeInfo],
) -> OrcaResult<&'a OrcaBotHomeInfo> {
    let matches: Vec<&OrcaBotHomeInfo> = if let Some(sel) = explicit_selector {
        let trimmed = sel.trim();
        discovered
            .iter()
            .filter(|b| {
                b.id == trimmed
                    || b.name.eq_ignore_ascii_case(trimmed)
                    || b.folder_name.eq_ignore_ascii_case(trimmed)
            })
            .collect()
    } else {
        let at_role = format!("@{role}");
        let name_matches: Vec<&OrcaBotHomeInfo> = discovered
            .iter()
            .filter(|b| {
                b.name.eq_ignore_ascii_case(role) || b.name.eq_ignore_ascii_case(&at_role)
            })
            .collect();
        if !name_matches.is_empty() {
            name_matches
        } else {
            discovered
                .iter()
                .filter(|b| b.folder_name.eq_ignore_ascii_case(role))
                .collect()
        }
    };

    match matches.as_slice() {
        [single] => Ok(*single),
        [] => {
            let existing: Vec<String> = discovered
                .iter()
                .map(|b| format!("{} (folder={})", b.name, b.folder_name))
                .collect();
            let selector_hint = explicit_selector
                .map(|s| format!("selector '{s}'"))
                .unwrap_or_else(|| format!("default name '{role}'"));
            Err(OrcaError::NotFound(format!(
                "no StablyAI Orca UI bot matched role '{role}' ({selector_hint}). Discovered bots: [{}]. Create the bot in Orca UI or pass --map {role}=<bot-name>.",
                existing.join(", ")
            )))
        }
        many => {
            let names: Vec<String> = many
                .iter()
                .map(|b| format!("{} (id={}, folder={})", b.name, b.id, b.folder_name))
                .collect();
            Err(OrcaError::Validation(format!(
                "ambiguous match for role '{role}': [{}]. Disambiguate with --map {role}=<bot-id-or-folder>.",
                names.join(", ")
            )))
        }
    }
}

fn list_stale_kernel_skill_dirs(
    skills_root: &Path,
    active_skill_dir_name: &str,
) -> OrcaResult<Vec<String>> {
    if !skills_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut stale = Vec::new();
    for entry in fs::read_dir(skills_root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(KERNEL_BOT_SKILL_DIR_PREFIX) && name != active_skill_dir_name {
            stale.push(name);
        }
    }
    stale.sort();
    Ok(stale)
}

fn sync_surgical_skill_dir(
    skills_root: &Path,
    target_skill_dir_name: &str,
    skill_md: &str,
    references_dir: Option<&Path>,
    stale_dirs: &[String],
) -> OrcaResult<()> {
    fs::create_dir_all(skills_root)?;
    let pid = std::process::id();
    let staging = skills_root.join(format!(".{target_skill_dir_name}.{pid}.tmp"));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;
    fs::write(staging.join("SKILL.md"), skill_md)?;

    if let Some(src_refs) = references_dir {
        let dst_refs = staging.join("references");
        fs::create_dir_all(&dst_refs)?;
        for entry in fs::read_dir(src_refs)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_file() && !ft.is_symlink() {
                fs::copy(entry.path(), dst_refs.join(entry.file_name()))?;
            }
        }
    }

    let final_dir = skills_root.join(target_skill_dir_name);
    let backup_dir = skills_root.join(format!(".{target_skill_dir_name}.{pid}.bak"));
    if backup_dir.exists() {
        fs::remove_dir_all(&backup_dir)?;
    }
    let had_existing = final_dir.exists();
    if had_existing {
        fs::rename(&final_dir, &backup_dir)?;
    }
    if let Err(err) = fs::rename(&staging, &final_dir) {
        if had_existing && backup_dir.exists() {
            let _ = fs::rename(&backup_dir, &final_dir);
        }
        let _ = fs::remove_dir_all(&staging);
        return Err(OrcaError::Io(format!(
            "failed to install skill directory {}: {err}",
            final_dir.display()
        )));
    }
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }

    // Remove only stale `orca-kernel-*` skill directories; never touch user-owned skills.
    for stale_name in stale_dirs {
        let stale_path = skills_root.join(stale_name);
        if stale_path.is_dir() {
            fs::remove_dir_all(&stale_path)?;
        } else if stale_path.exists() {
            fs::remove_file(&stale_path)?;
        }
    }
    Ok(())
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> OrcaResult<()> {
    let parent = target.parent().ok_or_else(|| {
        OrcaError::Validation(format!("target file has no parent: {}", target.display()))
    })?;
    fs::create_dir_all(parent)?;
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{file_name}.orca-kernel.{}.tmp", std::process::id()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, target)?;
    Ok(())
}

/// Rewrites the YAML frontmatter `name:` field in `SKILL.md` so the installed directory
/// `skills/orca-kernel-<role>/` matches its declared skill name cleanly across all agents.
pub fn rewrite_skill_frontmatter_name(markdown: &str, new_name: &str) -> OrcaResult<String> {
    let mut out = Vec::new();
    let mut lines = markdown.lines();
    let Some(first) = lines.next() else {
        return Err(OrcaError::Validation("SKILL.md is empty".to_string()));
    };
    if first.trim() != "---" {
        return Err(OrcaError::Validation(
            "SKILL.md missing opening YAML frontmatter '---'".to_string(),
        ));
    }
    out.push(first.to_string());
    let mut replaced = false;
    let mut in_frontmatter = true;
    for line in lines {
        if in_frontmatter {
            if line.trim() == "---" {
                in_frontmatter = false;
                out.push(line.to_string());
            } else if !replaced && line.trim_start().starts_with("name:") {
                out.push(format!("name: {new_name}"));
                replaced = true;
            } else {
                out.push(line.to_string());
            }
        } else {
            out.push(line.to_string());
        }
    }
    if in_frontmatter || !replaced {
        return Err(OrcaError::Validation(
            "SKILL.md YAML frontmatter missing closing '---' or 'name:' field".to_string(),
        ));
    }
    let mut rendered = out.join("\n");
    if markdown.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_only_frontmatter_name_preserving_body() -> OrcaResult<()> {
        let src = "---\nname: old-slug\ndescription: A helpful workflow.\n---\n\n# Body\nname: keep-me\n";
        let dst = rewrite_skill_frontmatter_name(src, "orca-kernel-lead")?;
        assert!(dst.starts_with("---\nname: orca-kernel-lead\ndescription: A helpful workflow.\n---"));
        assert!(dst.contains("name: keep-me\n"));
        Ok(())
    }
}
