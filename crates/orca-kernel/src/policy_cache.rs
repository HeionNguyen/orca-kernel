use std::fs;
use std::path::{Path, PathBuf};

use orca_types::{
    DEFAULT_KERNEL_HOME_REL, DEFAULT_REPO_CANONICAL_MD, DEFAULT_REPO_POLICY_LOCK,
    DEFAULT_REPO_POLICY_TOML, DEFAULT_REPO_SPEC_IR_TOML, OrcaError, OrcaResult,
    ensure_git_info_exclude_orca, now_epoch_ms, resolve_main_repo_root, sha256_str,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Subdirectory under `~/.orca/kernel/` storing read-only shadow backups of locked repo policies.
pub const POLICY_CACHE_DIR_NAME: &str = "policy-cache";

/// Canonical out-of-band `.orca/` governance files mirrored into the shadow backup cache.
pub const POLICY_BUNDLE_REL_PATHS: &[&str] = &[
    DEFAULT_REPO_SPEC_IR_TOML,
    DEFAULT_REPO_POLICY_TOML,
    DEFAULT_REPO_POLICY_LOCK,
    DEFAULT_REPO_CANONICAL_MD,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PolicyCacheMetadata {
    schema_version: u32,
    repo_root: String,
    repo_key: String,
    backed_up_at_ms: i64,
    files: Vec<String>,
}

/// Machine-readable report emitted after updating a repository's shadow policy backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyBackupReport {
    pub repo_root: String,
    pub cache_dir: String,
    pub repo_key: String,
    pub backed_up_files: Vec<String>,
}

/// Machine-readable report emitted after restoring `.orca/` governance files from shadow backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyRestoreReport {
    pub repo_root: String,
    pub cache_dir: String,
    pub repo_key: String,
    pub restored_files: Vec<String>,
    pub git_excluded_orca: bool,
}

/// Resolves the default shadow policy cache root (`$ORCA_KERNEL_HOME/policy-cache` or
/// `~/.orca/kernel/policy-cache`).
pub fn default_policy_cache_root() -> OrcaResult<PathBuf> {
    if let Some(custom) = std::env::var_os("ORCA_KERNEL_HOME")
        && !custom.is_empty()
    {
        return Ok(PathBuf::from(custom).join(POLICY_CACHE_DIR_NAME));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            OrcaError::Validation(
                "unable to determine user home directory (ORCA_KERNEL_HOME/HOME/USERPROFILE unset)"
                    .to_string(),
            )
        })?;
    Ok(home.join(DEFAULT_KERNEL_HOME_REL).join(POLICY_CACHE_DIR_NAME))
}

/// Computes the deterministic 16-hex-char shadow cache key for a repository's canonical main root.
pub fn repo_policy_cache_key(repo: &Path) -> String {
    let main_repo = resolve_main_repo_root(repo);
    let canonical = fs::canonicalize(&main_repo).unwrap_or(main_repo);
    let normalized = canonical.to_string_lossy().replace('\\', "/");
    let digest = sha256_str(&normalized);
    digest.chars().take(16).collect()
}

/// Resolves the per-repository shadow backup directory `<cache_root>/<repo_hash>`.
pub fn repo_policy_cache_dir(repo: &Path, cache_root: Option<&Path>) -> OrcaResult<PathBuf> {
    let root = match cache_root {
        Some(dir) => dir.to_path_buf(),
        None => default_policy_cache_root()?,
    };
    Ok(root.join(repo_policy_cache_key(repo)))
}

/// Returns `true` iff a shadow policy backup containing `policy.toml` exists for `repo`.
pub fn has_policy_shadow_backup(repo: &Path, cache_root: Option<&Path>) -> bool {
    let Ok(dir) = repo_policy_cache_dir(repo, cache_root) else {
        return false;
    };
    dir.join("policy.toml").is_file()
}

/// Mirrors existing out-of-band governance files (`spec.ir.toml`, `policy.toml`, `policy.lock`,
/// `SPEC-CANONICAL.md`) from `<main_repo>/.orca/` into `~/.orca/kernel/policy-cache/<repo_hash>/`
/// to protect against accidental `git clean -fdx`.
pub fn backup_policy_bundle(
    repo: &Path,
    cache_root: Option<&Path>,
) -> OrcaResult<PolicyBackupReport> {
    let main_repo = resolve_main_repo_root(repo);
    let canonical_repo = fs::canonicalize(&main_repo).unwrap_or_else(|_| main_repo.clone());
    let repo_key = repo_policy_cache_key(&canonical_repo);
    let cache_dir = repo_policy_cache_dir(&canonical_repo, cache_root)?;
    fs::create_dir_all(&cache_dir)?;

    let mut backed_up_files = Vec::new();
    for rel_path in POLICY_BUNDLE_REL_PATHS {
        let src = canonical_repo.join(rel_path);
        let Some(file_name) = Path::new(rel_path).file_name() else {
            continue;
        };
        let dst = cache_dir.join(file_name);
        if src.is_file() {
            fs::copy(&src, &dst)?;
            backed_up_files.push((*rel_path).to_string());
        } else if dst.is_file() {
            let _ = fs::remove_file(&dst);
        }
    }

    if backed_up_files.is_empty() {
        return Err(OrcaError::NotFound(format!(
            "no `.orca/` policy bundle files found under {} to back up",
            canonical_repo.display()
        )));
    }

    let meta = PolicyCacheMetadata {
        schema_version: 1,
        repo_root: canonical_repo.display().to_string(),
        repo_key: repo_key.clone(),
        backed_up_at_ms: now_epoch_ms(),
        files: backed_up_files.clone(),
    };
    fs::write(
        cache_dir.join("metadata.json"),
        serde_json::to_vec_pretty(&meta)?,
    )?;

    Ok(PolicyBackupReport {
        repo_root: canonical_repo.display().to_string(),
        cache_dir: cache_dir.display().to_string(),
        repo_key,
        backed_up_files,
    })
}

/// Restores out-of-band `.orca/` governance files from `~/.orca/kernel/policy-cache/<repo_hash>/`
/// back into `<main_repo>/.orca/` and ensures `.orca/` is excluded in `.git/info/exclude`.
pub fn restore_policy_bundle(
    repo: &Path,
    cache_root: Option<&Path>,
) -> OrcaResult<PolicyRestoreReport> {
    let main_repo = resolve_main_repo_root(repo);
    let canonical_repo = fs::canonicalize(&main_repo).unwrap_or_else(|_| main_repo.clone());
    let repo_key = repo_policy_cache_key(&canonical_repo);
    let cache_dir = repo_policy_cache_dir(&canonical_repo, cache_root)?;
    if !cache_dir.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "no shadow policy backup found at {} for repository {}",
            cache_dir.display(),
            canonical_repo.display()
        )));
    }

    let mut restored_files = Vec::new();
    for rel_path in POLICY_BUNDLE_REL_PATHS {
        let Some(file_name) = Path::new(rel_path).file_name() else {
            continue;
        };
        let src = cache_dir.join(file_name);
        if !src.is_file() {
            continue;
        }
        let dst = canonical_repo.join(rel_path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)?;
        restored_files.push((*rel_path).to_string());
    }

    if restored_files.is_empty() {
        return Err(OrcaError::NotFound(format!(
            "shadow policy cache directory {} contains no restorable policy files",
            cache_dir.display()
        )));
    }

    let git_excluded_orca = ensure_git_info_exclude_orca(&canonical_repo)?;

    Ok(PolicyRestoreReport {
        repo_root: canonical_repo.display().to_string(),
        cache_dir: cache_dir.display().to_string(),
        repo_key,
        restored_files,
        git_excluded_orca,
    })
}
