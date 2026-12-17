use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use orca_types::{OrcaError, OrcaResult, sha256_hex, sha256_parts};
use serde::{Deserialize, Serialize};

/// Directories excluded from CoW workspace snapshots and tree hashing.
const IGNORED_DIRS: &[&str] = &[".git", "target", ".orca-nextgen-state", "node_modules"];

/// Deterministic content-addressed snapshot of all regular files in a workspace tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeSnapshot {
    /// Sorted map of normalized workspace-relative file paths to lowercase SHA-256 hex digests.
    pub files: BTreeMap<String, String>,
}

/// Difference between two `TreeSnapshot`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDiff {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

impl TreeDiff {
    /// Sorted list of every file added, modified, or deleted.
    pub fn touched_all(&self) -> Vec<String> {
        let mut all = Vec::with_capacity(self.added.len() + self.modified.len() + self.deleted.len());
        all.extend(self.added.iter().cloned());
        all.extend(self.modified.iter().cloned());
        all.extend(self.deleted.iter().cloned());
        all.sort();
        all.dedup();
        all
    }

    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }
}

impl TreeSnapshot {
    /// Captures a deterministic content-addressed snapshot of `root`.
    pub fn capture(root: &Path) -> OrcaResult<Self> {
        if !root.exists() {
            return Err(OrcaError::NotFound(format!(
                "workspace root does not exist: {}",
                root.display()
            )));
        }
        let mut files = BTreeMap::new();
        walk_hash(root, root, &mut files)?;
        Ok(Self { files })
    }

    /// Computes a canonical SHA-256 root hash over all `(path, file_hash)` pairs.
    pub fn tree_hash(&self) -> String {
        let mut buf = Vec::new();
        for (path, hash) in &self.files {
            buf.extend_from_slice(path.as_bytes());
            buf.push(0);
            buf.extend_from_slice(hash.as_bytes());
            buf.push(b'\n');
        }
        sha256_parts(&[b"orca.tree_snapshot.v1", &buf])
    }

    /// Computes the exact diff from `self` (before) to `after`.
    pub fn diff(&self, after: &TreeSnapshot) -> TreeDiff {
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();

        for (path, after_hash) in &after.files {
            match self.files.get(path) {
                None => added.push(path.clone()),
                Some(before_hash) if before_hash != after_hash => modified.push(path.clone()),
                Some(_) => {}
            }
        }
        for path in self.files.keys() {
            if !after.files.contains_key(path) {
                deleted.push(path.clone());
            }
        }

        TreeDiff {
            added,
            modified,
            deleted,
        }
    }
}

pub(crate) fn is_ignored_dir_name(name: &str) -> bool {
    IGNORED_DIRS.contains(&name)
}

fn walk_hash(root: &Path, current: &Path, out: &mut BTreeMap<String, String>) -> OrcaResult<()> {
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry in fs::read_dir(current)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            if is_ignored_dir_name(&name_str) {
                continue;
            }
            walk_hash(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path.strip_prefix(root).map_err(|e| {
                OrcaError::Io(format!("failed to compute relative path: {e}"))
            })?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let bytes = fs::read(&path)?;
            out.insert(rel_str, sha256_hex(&bytes));
        }
    }
    Ok(())
}
