use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use orca_types::{OrcaError, OrcaResult, normalize_rel_path, path_is_within};
use serde::{Deserialize, Serialize};

use crate::cow::SlotHandle;
use crate::snapshot::TreeSnapshot;

/// Verified footprint-contained patch extracted from a single CoW shadow slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedPatch {
    pub stage_id: String,
    pub slot_root: PathBuf,
    pub base_tree_hash: String,
    pub candidate_tree_hash: String,
    pub added_or_modified: Vec<String>,
    pub deleted: Vec<String>,
    pub touched_files: Vec<String>,
}

/// Result of a 3-phase transactional wave commit into the target repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveCommitResult {
    pub previous_tree_hash: String,
    pub new_tree_hash: String,
    pub committed_files: Vec<String>,
    pub stage_count: usize,
}

/// Verifies `touched ⊆ write_footprint` using boundary-aware relative path containment.
pub fn verify_footprint_containment(
    touched: &[String],
    write_footprint: &[String],
) -> OrcaResult<()> {
    let mut norm_writes = Vec::with_capacity(write_footprint.len());
    for w in write_footprint {
        norm_writes.push(normalize_rel_path(w)?);
    }

    let mut out_of_scope = Vec::new();
    for raw_path in touched {
        let norm = normalize_rel_path(raw_path)?;
        let covered = norm_writes
            .iter()
            .any(|prefix| path_is_within(&norm, prefix));
        if !covered {
            out_of_scope.push(norm);
        }
    }

    if !out_of_scope.is_empty() {
        return Err(OrcaError::FrameViolation(format!(
            "touched files escape contracted write_footprint: {:?}",
            out_of_scope
        )));
    }
    Ok(())
}

/// Extracts a `ScopedPatch` by diffing `slot.base_snapshot` against the live slot tree
/// and strictly enforcing `touched ⊆ write_footprint`.
pub fn extract_scoped_patch(
    stage_id: &str,
    slot: &SlotHandle,
    write_footprint: &[String],
) -> OrcaResult<ScopedPatch> {
    let after = TreeSnapshot::capture(&slot.slot_root)?;
    let diff = slot.base_snapshot.diff(&after);
    let touched_files = diff.touched_all();
    verify_footprint_containment(&touched_files, write_footprint)?;

    let mut added_or_modified = diff.added;
    added_or_modified.extend(diff.modified);
    added_or_modified.sort();

    Ok(ScopedPatch {
        stage_id: stage_id.to_string(),
        slot_root: slot.slot_root.clone(),
        base_tree_hash: slot.base_snapshot.tree_hash(),
        candidate_tree_hash: after.tree_hash(),
        added_or_modified,
        deleted: diff.deleted,
        touched_files,
    })
}

/// 3-Phase Transactional Wave Commit (Disjoint Fast-Path + Atomic Rollback):
///
/// 1. **Pre-flight:** verifies all patches share the current `target_repo` base tree hash and
///    have pairwise disjoint `touched_files` (`∀ i≠j: touched_i ∩ touched_j = ∅`).
/// 2. **Backup & Apply:** snapshots original target bytes for every touched path, applies all
///    writes/deletes, and rolls back 100% of mutations on any I/O error.
/// 3. **Post-verify:** recomputes the committed target tree hash deterministically.
pub fn commit_wave_transactional(
    target_repo: &Path,
    patches: &[ScopedPatch],
) -> OrcaResult<WaveCommitResult> {
    let live_base = TreeSnapshot::capture(target_repo)?;
    let live_base_hash = live_base.tree_hash();

    // Phase 1: Base hash lock & pairwise disjointness verification.
    let mut seen_files: BTreeMap<String, String> = BTreeMap::new();
    for patch in patches {
        if patch.base_tree_hash != live_base_hash {
            return Err(OrcaError::FrameViolation(format!(
                "stale base_tree_hash for stage '{}': expected '{}', live target is '{}'",
                patch.stage_id, patch.base_tree_hash, live_base_hash
            )));
        }
        for file in &patch.touched_files {
            if let Some(other_stage) = seen_files.insert(file.clone(), patch.stage_id.clone()) {
                return Err(OrcaError::FrameViolation(format!(
                    "wave write collision on '{file}' between stages '{other_stage}' and '{}'",
                    patch.stage_id
                )));
            }
        }
    }

    // Phase 2: Snapshot original contents before mutating target_repo.
    let mut backups: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    for rel in seen_files.keys() {
        let target_path = target_repo.join(rel);
        if target_path.exists() {
            backups.insert(rel.clone(), Some(fs::read(&target_path)?));
        } else {
            backups.insert(rel.clone(), None);
        }
    }

    // Apply all patches atomically; restore backups if any operation fails.
    let apply_res: OrcaResult<()> = (|| {
        for patch in patches {
            for rel in &patch.added_or_modified {
                let src = patch.slot_root.join(rel);
                let dst = target_repo.join(rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&src, &dst)?;
            }
            for rel in &patch.deleted {
                let dst = target_repo.join(rel);
                if dst.exists() {
                    fs::remove_file(&dst)?;
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = apply_res {
        for (rel, original) in backups {
            let dst = target_repo.join(&rel);
            match original {
                Some(bytes) => {
                    if let Some(parent) = dst.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::write(&dst, bytes);
                }
                None => {
                    let _ = fs::remove_file(&dst);
                }
            }
        }
        return Err(err);
    }

    // Phase 3: Post-commit tree hash verification.
    let committed_snap = TreeSnapshot::capture(target_repo)?;
    let committed_files: Vec<String> = seen_files
        .into_keys()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Ok(WaveCommitResult {
        previous_tree_hash: live_base_hash,
        new_tree_hash: committed_snap.tree_hash(),
        committed_files,
        stage_count: patches.len(),
    })
}
