mod diff_sketch;
mod indexer;
mod query;
mod snippets;
mod sql;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use orca_types::{OrcaError, OrcaResult};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

pub use snippets::{read_inline_snippet, read_line_range};

use sql::open_sqlite_db;

/// Summary metrics returned after indexing a Cargo workspace into `base.facts.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexStats {
    pub crate_count: usize,
    pub files_indexed: usize,
    pub node_count: usize,
    pub edge_count: usize,
    pub impl_method_count: usize,
    pub coverage_gap_count: usize,
    pub duration_ms: u64,
}

/// Summary metrics returned after updating a per-slot `overlay.<slot>.db` ($O(|\Delta\text{files}|)$).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayUpdateStats {
    pub files_reindexed: usize,
    pub files_deleted: usize,
    pub overlay_nodes: usize,
    pub overlay_edges: usize,
    pub duration_ms: u64,
}

/// Meta Glean-inspired Stacked Immutable Fact Store (`base.facts.db` + optional `overlay.<slot>.db`).
///
/// - `base.facts.db` is indexed once at `SHA_BASE` and shared across workers.
/// - `overlay.<slot>.db` indexes ONLY files changed inside a CoW shadow slot ($O(|\Delta\text{files}|)$).
/// - Every query executes against the merged virtual view `Overlay |> Base` at `< 1 ms` latency.
#[derive(Clone)]
pub struct StackedFactStore {
    repo_root: PathBuf,
    overlay_root: Option<PathBuf>,
    base_conn: Arc<Mutex<Connection>>,
    overlay_conn: Option<Arc<Mutex<Connection>>>,
}

impl StackedFactStore {
    /// Opens or creates a Base-only `StackedFactStore` backed by `base_db_path`.
    pub fn open_base(
        repo_root: impl AsRef<Path>,
        base_db_path: impl AsRef<Path>,
    ) -> OrcaResult<Self> {
        let conn = open_sqlite_db(base_db_path.as_ref())?;
        Ok(Self {
            repo_root: repo_root.as_ref().to_path_buf(),
            overlay_root: None,
            base_conn: Arc::new(Mutex::new(conn)),
            overlay_conn: None,
        })
    }

    /// Attaches a per-slot `overlay.<slot>.db` on top of an existing immutable `base.facts.db`.
    pub fn with_overlay(
        &self,
        slot_root: impl AsRef<Path>,
        overlay_db_path: impl AsRef<Path>,
    ) -> OrcaResult<Self> {
        let ovl = open_sqlite_db(overlay_db_path.as_ref())?;
        Ok(Self {
            repo_root: self.repo_root.clone(),
            overlay_root: Some(slot_root.as_ref().to_path_buf()),
            base_conn: Arc::clone(&self.base_conn),
            overlay_conn: Some(Arc::new(Mutex::new(ovl))),
        })
    }

    pub fn active_source_root(&self) -> &Path {
        self.overlay_root.as_deref().unwrap_or(&self.repo_root)
    }

    pub(super) fn lock_base(&self) -> OrcaResult<MutexGuard<'_, Connection>> {
        self.base_conn
            .lock()
            .map_err(|_| OrcaError::Ledger("base fact store mutex poisoned".to_string()))
    }

    pub(super) fn lock_overlay(&self) -> OrcaResult<Option<MutexGuard<'_, Connection>>> {
        match &self.overlay_conn {
            Some(ovl) => ovl
                .lock()
                .map(Some)
                .map_err(|_| OrcaError::Ledger("overlay fact store mutex poisoned".to_string())),
            None => Ok(None),
        }
    }
}
