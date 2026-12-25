use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::OrcaResult;

/// Canonical runtime state directory for `orca-kernel` artifacts, ledger, and CoW shadow slots.
pub const DEFAULT_STATE_DIR: &str = ".orca/state";
/// Canonical durable SQLite WAL kernel ledger path.
pub const DEFAULT_LEDGER_PATH: &str = ".orca/state/kernel.sqlite";
/// Canonical S-Glean base symbol fact store path.
pub const DEFAULT_FACTS_DB_PATH: &str = ".orca/state/base.facts.db";
/// Canonical per-worktree signed stage lease path written for Ephemeral Workers.
pub const DEFAULT_STAGE_LEASE_PATH: &str = ".orca/stage-lease.json";
/// Canonical per-repo HMAC secret key path used to sign and verify `stage-lease.json`.
pub const DEFAULT_STAGE_LEASE_KEY_PATH: &str = ".orca/state/lease.key";
/// Canonical Repo Spec IR manifest path (`in_repo`, out-of-band / git-excluded).
pub const DEFAULT_REPO_SPEC_IR_TOML: &str = ".orca/spec.ir.toml";
/// Canonical auto-generated read-only Markdown projection of `.orca/spec.ir.toml`.
pub const DEFAULT_REPO_CANONICAL_MD: &str = ".orca/SPEC-CANONICAL.md";
/// Canonical user-home relative directory for `orca-kernel` binary and governance packs (`~/.orca/kernel`).
pub const DEFAULT_KERNEL_HOME_REL: &str = ".orca/kernel";
/// Canonical default capacity/RTO scheduler domain.
pub const DEFAULT_SCHEDULER_DOMAIN: &str = "llm-default";
/// Canonical fallback run identifier when `--run-id` is optional.
pub const DEFAULT_RUN_ID: &str = "default-run";

/// Directory/file segment names always excluded anywhere in a workspace tree scan, CoW clone,
/// `TreeSnapshot`, or worktree diff.
///
/// `.orca` is treated 100% out-of-band (git-excluded via `.git/info/exclude` or `.gitignore`) so
/// `main_repo`, `git worktree`s, and `git archive <base_sha>` TCB slots always produce identical
/// content-addressed tree hashes.
const IGNORED_SEGMENT_NAMES: &[&str] = &[".git", ".orca", "target", "node_modules"];

/// Returns `true` iff a workspace-relative directory or file path should be skipped during
/// snapshots, CoW cloning, worktree diffs, and Rust source scanning.
///
/// Excludes `.git`, `.orca` (entire out-of-band governance & state directory), `target`, and
/// `node_modules`.
pub fn is_ignored_workspace_rel_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./").trim_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    trimmed
        .split('/')
        .any(|seg| IGNORED_SEGMENT_NAMES.contains(&seg))
}

/// Resolves the shared Git common directory (`<main_repo>/.git`) for a repository or linked
/// `git worktree` in `< 0.1ms` with zero subprocesses.
///
/// Walks upward from `start` until a `.git` directory or worktree `.git` pointer file is found.
pub fn resolve_git_common_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    if cur.is_file() {
        cur = cur.parent()?.to_path_buf();
    }
    loop {
        let dot_git = cur.join(".git");
        if dot_git.is_dir() {
            return Some(fs::canonicalize(&dot_git).unwrap_or(dot_git));
        }
        if dot_git.is_file() {
            let content = fs::read_to_string(&dot_git).ok()?;
            let gitdir_raw = content
                .lines()
                .find_map(|line| line.trim().strip_prefix("gitdir:"))?
                .trim();
            if gitdir_raw.is_empty() {
                return None;
            }
            let wt_gitdir = {
                let p = PathBuf::from(gitdir_raw);
                if p.is_absolute() { p } else { cur.join(p) }
            };
            let wt_gitdir = fs::canonicalize(&wt_gitdir).unwrap_or(wt_gitdir);

            // Standard Git worktree layout writes `commondir` (typically `../..`) inside `.git/worktrees/<name>`.
            let commondir_file = wt_gitdir.join("commondir");
            if commondir_file.is_file()
                && let Ok(common_raw) = fs::read_to_string(&commondir_file)
            {
                let trimmed = common_raw.trim();
                if !trimmed.is_empty() {
                    let common = {
                        let p = PathBuf::from(trimmed);
                        if p.is_absolute() {
                            p
                        } else {
                            wt_gitdir.join(p)
                        }
                    };
                    return Some(fs::canonicalize(&common).unwrap_or(common));
                }
            }

            // Fallback: if path looks like `<main>/.git/worktrees/<name>`, ascend 2 levels.
            if wt_gitdir
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "worktrees")
                && let Some(common) = wt_gitdir.parent().and_then(Path::parent)
            {
                return Some(fs::canonicalize(common).unwrap_or_else(|_| common.to_path_buf()));
            }
            return Some(wt_gitdir);
        }
        if !cur.pop() {
            return None;
        }
    }
}

/// Resolves the main repository root directory for `dir` in `< 0.1ms` (zero subprocesses).
///
/// - When `dir` is inside a linked `git worktree`, returns the owning `<main_repo>` root so
///   out-of-band `<main_repo>/.orca/{spec.ir.toml,policy.toml,policy.lock}` is inherited cleanly.
/// - When `dir` is already the main repository (or not a git repository), returns `dir`.
pub fn resolve_main_repo_root(dir: &Path) -> PathBuf {
    let probe = if dir.is_file() {
        dir.parent().unwrap_or(dir)
    } else {
        dir
    };
    let Some(common_git_dir) = resolve_git_common_dir(probe) else {
        return dir.to_path_buf();
    };
    if common_git_dir.file_name().is_some_and(|n| n == ".git")
        && let Some(main_root) = common_git_dir.parent()
    {
        return main_root.to_path_buf();
    }
    dir.to_path_buf()
}

/// Idempotently ensures `.orca/` is excluded in `<git-common-dir>/info/exclude` without touching
/// tracked `.gitignore` files (compatible with strict OSS-Hygiene gates and all linked worktrees).
///
/// Returns `Ok(true)` if `.orca/` was newly appended, `Ok(false)` if already present or `repo` is
/// not a Git repository.
pub fn ensure_git_info_exclude_orca(repo: &Path) -> OrcaResult<bool> {
    let Some(common_git_dir) = resolve_git_common_dir(repo) else {
        return Ok(false);
    };
    let info_dir = common_git_dir.join("info");
    fs::create_dir_all(&info_dir)?;
    let exclude_path = info_dir.join("exclude");
    let existing = if exclude_path.is_file() {
        fs::read_to_string(&exclude_path)?
    } else {
        String::new()
    };

    let already_excluded = existing.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.starts_with('#') && matches!(trimmed, ".orca" | ".orca/" | "/.orca" | "/.orca/")
    });
    if already_excluded {
        return Ok(false);
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str("# orca-kernel out-of-band governance and runtime state\n.orca/\n");
    fs::write(&exclude_path, updated)?;
    Ok(true)
}

/// Recursively collects normalized workspace-relative `.rs` file paths under `start_dir`,
/// skipping `.git`, `.orca`, `target`, and `node_modules`.
pub fn collect_rs_files(
    repo_root: &Path,
    start_dir: &Path,
    out: &mut BTreeSet<String>,
) -> OrcaResult<()> {
    if !start_dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(start_dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(repo_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if is_ignored_workspace_rel_path(&rel_str) {
            continue;
        }
        if ft.is_dir() {
            collect_rs_files(repo_root, &path, out)?;
        } else if ft.is_file() && path.extension().is_some_and(|e| e == "rs") {
            out.insert(rel_str);
        }
    }
    Ok(())
}

/// Canonical single-source-of-truth secret/private-key marker scanner shared across
/// CST Static Radar (`orca-verify`) and Runtime Qualitative Guard (`orca-kernel`).
pub fn detect_secret_marker(text: &str) -> Option<&'static str> {
    for pat in [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ] {
        if text.contains(pat) {
            return Some(pat);
        }
    }
    for (idx, _) in text.match_indices("AKIA") {
        let tail = &text[idx + 4..];
        let count = tail
            .chars()
            .take(16)
            .filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            .count();
        if count == 16 {
            return Some("AKIA...");
        }
    }
    for pat in ["ghp_", "gho_", "sk-live-", "sk-ant-"] {
        for (idx, _) in text.match_indices(pat) {
            let tail = &text[idx + pat.len()..];
            let len = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if len >= 12 {
                return Some(pat);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_workspace_paths_exclude_entire_orca_directory_out_of_band() {
        assert!(is_ignored_workspace_rel_path(".orca"));
        assert!(is_ignored_workspace_rel_path(".orca/"));
        assert!(is_ignored_workspace_rel_path(".orca/state/kernel.sqlite"));
        assert!(is_ignored_workspace_rel_path(".orca/state"));
        assert!(is_ignored_workspace_rel_path(".orca/stage-lease.json"));
        assert!(is_ignored_workspace_rel_path("./.orca/stage-lease.json"));
        assert!(is_ignored_workspace_rel_path(".orca/policy.toml"));
        assert!(is_ignored_workspace_rel_path(".orca/policy.lock"));
        assert!(is_ignored_workspace_rel_path(".orca/spec.ir.toml"));
        assert!(is_ignored_workspace_rel_path(".orca/SPEC-CANONICAL.md"));
        assert!(is_ignored_workspace_rel_path(".git/HEAD"));
        assert!(is_ignored_workspace_rel_path("target/debug/orca-kernel"));

        assert!(!is_ignored_workspace_rel_path("Cargo.toml"));
        assert!(!is_ignored_workspace_rel_path("AGENTS.md"));
        assert!(!is_ignored_workspace_rel_path("crates/orca-types/src/lib.rs"));
    }
}
