use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use orca_types::{
    OrcaError, OrcaResult, ProvisionMethod, is_ignored_workspace_rel_path, normalize_rel_path,
    paths_overlap,
};
use serde::{Deserialize, Serialize};

use crate::commit::{ScopedPatch, verify_footprint_containment};
use crate::cow::{SlotHandle, SlotManager};
use crate::git_delivery::assert_not_protected_branch;
use crate::snapshot::TreeSnapshot;

/// Complete real-disk diff extracted from an external StablyAI Orca Git Worktree relative to `base_sha`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalWorktreeDiff {
    pub worktree_root: PathBuf,
    pub base_sha: String,
    pub head_sha: String,
    pub touched_files: Vec<String>,
    pub added_or_modified: BTreeMap<String, Vec<u8>>,
    pub deleted: Vec<String>,
}

impl ExternalWorktreeDiff {
    /// Converts this external worktree diff into a verified [`ScopedPatch`] compatible with
    /// [`crate::commit::commit_wave_transactional`], strictly enforcing `touched ⊆ write_footprint`.
    pub fn to_scoped_patch(
        &self,
        stage_id: &str,
        base_tree_hash: &str,
        write_footprint: &[String],
    ) -> OrcaResult<ScopedPatch> {
        verify_footprint_containment(&self.touched_files, write_footprint)?;
        let candidate_tree_hash = TreeSnapshot::capture(&self.worktree_root)?.tree_hash();
        let added_or_modified: Vec<String> = self.added_or_modified.keys().cloned().collect();
        Ok(ScopedPatch {
            stage_id: stage_id.to_string(),
            slot_root: self.worktree_root.clone(),
            base_tree_hash: base_tree_hash.to_string(),
            candidate_tree_hash,
            added_or_modified,
            deleted: self.deleted.clone(),
            touched_files: self.touched_files.clone(),
        })
    }
}

/// Extracts all committed, staged, unstaged, and untracked changes inside `worktree_root`
/// relative to `base_sha`, excluding `.git`, `target`, `node_modules`, `.orca/state`, and
/// `.orca/stage-lease.json`.
pub fn extract_external_worktree_diff(
    worktree_root: &Path,
    base_sha: &str,
) -> OrcaResult<ExternalWorktreeDiff> {
    if !worktree_root.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "external worktree directory does not exist: {}",
            worktree_root.display()
        )));
    }
    let head_sha = git_stdout_trimmed(worktree_root, &["rev-parse", "HEAD"])?;
    let resolved_base = git_stdout_trimmed(worktree_root, &["rev-parse", base_sha])?;

    let diff_bytes = git_stdout_bytes(
        worktree_root,
        &["diff", "--name-status", "-z", &resolved_base],
    )?;
    let mut modified_set = BTreeSet::new();
    let mut deleted_set = BTreeSet::new();
    parse_name_status_z(&diff_bytes, &mut modified_set, &mut deleted_set)?;

    let untracked_bytes = git_stdout_bytes(
        worktree_root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?;
    for raw in untracked_bytes.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let path_str = String::from_utf8_lossy(raw).to_string();
        if let Ok(norm) = normalize_rel_path(&path_str)
            && !is_ignored_workspace_rel_path(&norm)
        {
            deleted_set.remove(&norm);
            modified_set.insert(norm);
        }
    }

    let mut added_or_modified = BTreeMap::new();
    let mut final_deleted = BTreeSet::new();
    for rel in modified_set {
        let full = worktree_root.join(&rel);
        if full.is_file() {
            added_or_modified.insert(rel, fs::read(&full)?);
        } else if !full.exists() {
            final_deleted.insert(rel);
        }
    }
    for rel in deleted_set {
        if !added_or_modified.contains_key(&rel) {
            final_deleted.insert(rel);
        }
    }

    let mut touched = BTreeSet::new();
    for k in added_or_modified.keys() {
        touched.insert(k.clone());
    }
    for d in &final_deleted {
        touched.insert(d.clone());
    }

    Ok(ExternalWorktreeDiff {
        worktree_root: fs::canonicalize(worktree_root)
            .unwrap_or_else(|_| worktree_root.to_path_buf()),
        base_sha: resolved_base,
        head_sha,
        touched_files: touched.into_iter().collect(),
        added_or_modified,
        deleted: final_deleted.into_iter().collect(),
    })
}

/// Enforces Axiom 2 TCB Immutability: rejects any worktree diff touching `held_out_prefixes`.
pub fn assert_held_out_immutable(
    touched_files: &[String],
    held_out_prefixes: &[String],
) -> OrcaResult<()> {
    let mut norm_held_out = Vec::with_capacity(held_out_prefixes.len());
    for raw in held_out_prefixes {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            norm_held_out.push(normalize_rel_path(trimmed)?);
        }
    }
    if norm_held_out.is_empty() {
        return Ok(());
    }
    let mut tampered = Vec::new();
    for file in touched_files {
        let norm_file = normalize_rel_path(file)?;
        if norm_held_out
            .iter()
            .any(|ho| paths_overlap(&norm_file, ho))
        {
            tampered.push(norm_file);
        }
    }
    if !tampered.is_empty() {
        return Err(OrcaError::CapabilityViolation(format!(
            "Axiom 2 (Held-Out Immutability) violation: worker diff modified protected held-out paths: {tampered:?}"
        )));
    }
    Ok(())
}

/// Materializes an untampered snapshot of `main_repo` at exact commit `base_sha` into a TCB CoW slot
/// (`git archive <base_sha> | tar -x`), ensuring zero `.git` metadata and clean `held_out_prefixes`.
pub fn materialize_base_sha_into_slot(
    main_repo: &Path,
    base_sha: &str,
    slot_manager: &SlotManager,
    slot_id: &str,
) -> OrcaResult<SlotHandle> {
    if !main_repo.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "main repository does not exist: {}",
            main_repo.display()
        )));
    }
    let resolved_base = git_stdout_trimmed(main_repo, &["rev-parse", base_sha])?;
    let started = Instant::now();
    let (slot_root, target_dir, tmp_dir) = slot_manager.prepare_empty_slot(slot_id)?;

    let mut archive = Command::new("git")
        .arg("-C")
        .arg(main_repo)
        .args(["archive", "--format=tar", &resolved_base])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| OrcaError::Io(format!("failed to spawn git archive: {e}")))?;

    let archive_stdout = archive.stdout.take().ok_or_else(|| {
        OrcaError::Io("failed to capture stdout from git archive".to_string())
    })?;

    let tar_output = Command::new("tar")
        .arg("-xf")
        .arg("-")
        .arg("-C")
        .arg(&slot_root)
        .stdin(Stdio::from(archive_stdout))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| OrcaError::Io(format!("failed to spawn tar extract: {e}")))?;

    let archive_output = archive
        .wait_with_output()
        .map_err(|e| OrcaError::Io(format!("failed waiting on git archive: {e}")))?;

    if !archive_output.status.success() {
        let stderr = String::from_utf8_lossy(&archive_output.stderr);
        return Err(OrcaError::Io(format!(
            "git archive '{resolved_base}' failed: {}",
            stderr.trim()
        )));
    }
    if !tar_output.status.success() {
        let stderr = String::from_utf8_lossy(&tar_output.stderr);
        return Err(OrcaError::Io(format!(
            "tar extract into TCB slot failed: {}",
            stderr.trim()
        )));
    }

    let provision_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    slot_manager.finalize_custom_slot(
        slot_id,
        slot_root,
        target_dir,
        tmp_dir,
        ProvisionMethod::TreeCopyFallback,
        provision_ms,
    )
}

/// Applies a verified [`ExternalWorktreeDiff`] onto an isolated TCB CoW [`SlotHandle`].
pub fn apply_external_diff_to_slot(
    slot: &SlotHandle,
    diff: &ExternalWorktreeDiff,
) -> OrcaResult<()> {
    for (rel, bytes) in &diff.added_or_modified {
        let norm = normalize_rel_path(rel)?;
        let dst = slot.slot_root.join(&norm);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dst, bytes)?;
    }
    for rel in &diff.deleted {
        let norm = normalize_rel_path(rel)?;
        let dst = slot.slot_root.join(&norm);
        if dst.is_file() {
            fs::remove_file(&dst)?;
        }
    }
    Ok(())
}

/// Checks out (or creates at `base_sha`) a non-protected local integration branch in `repo`.
pub fn checkout_or_create_integration_branch(
    repo: &Path,
    branch: &str,
    base_sha: &str,
    protected_branches: &[String],
) -> OrcaResult<()> {
    assert_not_protected_branch(branch, protected_branches)?;
    let exists = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", &format!("refs/heads/{branch}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if exists {
        git_check(repo, &["checkout", branch])?;
    } else {
        git_check(repo, &["checkout", "-b", branch, base_sha])?;
    }
    Ok(())
}

/// Stages all integrated files and creates a provenance commit on the active integration branch.
pub fn commit_integrated_wave_git(
    repo: &Path,
    message: &str,
    touched_files: &[String],
) -> OrcaResult<String> {
    if !touched_files.is_empty() {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(repo).args(["add", "-A", "--"]);
        for rel in touched_files {
            cmd.arg(rel);
        }
        let out = cmd
            .output()
            .map_err(|e| OrcaError::Io(format!("git add failed: {e}")))?;
        if !out.status.success() {
            return Err(OrcaError::Io(format!(
                "git add failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    git_check(repo, &["commit", "--allow-empty", "-m", message])?;
    git_stdout_trimmed(repo, &["rev-parse", "HEAD"])
}

fn parse_name_status_z(
    bytes: &[u8],
    modified: &mut BTreeSet<String>,
    deleted: &mut BTreeSet<String>,
) -> OrcaResult<()> {
    let mut parts = bytes.split(|&b| b == 0);
    while let Some(raw_status) = parts.next() {
        if raw_status.is_empty() {
            continue;
        }
        let status = String::from_utf8_lossy(raw_status);
        let code = status.chars().next().unwrap_or('?');
        match code {
            'R' | 'C' => {
                let Some(old_raw) = parts.next() else {
                    break;
                };
                let Some(new_raw) = parts.next() else {
                    break;
                };
                if code == 'R'
                    && let Ok(norm_old) = normalize_rel_path(&String::from_utf8_lossy(old_raw))
                    && !is_ignored_workspace_rel_path(&norm_old)
                {
                    deleted.insert(norm_old);
                }
                if let Ok(norm_new) = normalize_rel_path(&String::from_utf8_lossy(new_raw))
                    && !is_ignored_workspace_rel_path(&norm_new)
                {
                    modified.insert(norm_new);
                }
            }
            'D' => {
                let Some(path_raw) = parts.next() else {
                    break;
                };
                if let Ok(norm) = normalize_rel_path(&String::from_utf8_lossy(path_raw))
                    && !is_ignored_workspace_rel_path(&norm)
                {
                    deleted.insert(norm);
                }
            }
            _ => {
                let Some(path_raw) = parts.next() else {
                    break;
                };
                if let Ok(norm) = normalize_rel_path(&String::from_utf8_lossy(path_raw))
                    && !is_ignored_workspace_rel_path(&norm)
                {
                    modified.insert(norm);
                }
            }
        }
    }
    Ok(())
}

fn git_stdout_bytes(repo: &Path, args: &[&str]) -> OrcaResult<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| OrcaError::Io(format!("failed to invoke git {:?}: {e}", args)))?;
    if !out.status.success() {
        return Err(OrcaError::Io(format!(
            "git {:?} in '{}' failed: {}",
            args,
            repo.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

fn git_stdout_trimmed(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    let bytes = git_stdout_bytes(repo, args)?;
    Ok(String::from_utf8_lossy(&bytes).trim().to_string())
}

fn git_check(repo: &Path, args: &[&str]) -> OrcaResult<()> {
    let _ = git_stdout_bytes(repo, args)?;
    Ok(())
}
