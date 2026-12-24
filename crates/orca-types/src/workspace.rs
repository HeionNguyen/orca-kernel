use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::error::OrcaResult;
use crate::hash::path_is_within;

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
/// Canonical user-home relative directory for `orca-kernel` binary and governance packs (`~/.orca/kernel`).
pub const DEFAULT_KERNEL_HOME_REL: &str = ".orca/kernel";
/// Canonical default capacity/RTO scheduler domain.
pub const DEFAULT_SCHEDULER_DOMAIN: &str = "llm-default";
/// Canonical fallback run identifier when `--run-id` is optional.
pub const DEFAULT_RUN_ID: &str = "default-run";

/// Directory names always excluded anywhere in a workspace tree scan or CoW clone.
const IGNORED_SEGMENT_NAMES: &[&str] = &[".git", "target", "node_modules"];

/// Returns `true` iff a workspace-relative directory or file path should be skipped during
/// snapshots, CoW cloning, and Rust source scanning.
///
/// Specifically excludes `.git`, `target`, `node_modules`, `.orca/state`, and
/// `.orca/stage-lease.json` while preserving tracked declarative configuration files
/// such as `.orca/policy.toml` and `.orca/policy.lock`.
pub fn is_ignored_workspace_rel_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./").trim_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    if path_is_within(trimmed, DEFAULT_STATE_DIR) || trimmed == DEFAULT_STAGE_LEASE_PATH {
        return true;
    }
    trimmed
        .split('/')
        .any(|seg| IGNORED_SEGMENT_NAMES.contains(&seg))
}

/// Recursively collects normalized workspace-relative `.rs` file paths under `start_dir`,
/// skipping `.git`, `target`, `node_modules`, and `.orca/state`.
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
        if ft.is_dir() {
            if is_ignored_workspace_rel_path(&rel_str) {
                continue;
            }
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
    fn ignored_workspace_paths_exclude_state_and_stage_lease_only() {
        assert!(is_ignored_workspace_rel_path(".orca/state/kernel.sqlite"));
        assert!(is_ignored_workspace_rel_path(".orca/state"));
        assert!(is_ignored_workspace_rel_path(".orca/stage-lease.json"));
        assert!(is_ignored_workspace_rel_path("./.orca/stage-lease.json"));
        assert!(is_ignored_workspace_rel_path(".git/HEAD"));
        assert!(is_ignored_workspace_rel_path("target/debug/orca-kernel"));

        assert!(!is_ignored_workspace_rel_path(".orca/policy.toml"));
        assert!(!is_ignored_workspace_rel_path(".orca/policy.lock"));
        assert!(!is_ignored_workspace_rel_path("crates/orca-types/src/lib.rs"));
    }
}
