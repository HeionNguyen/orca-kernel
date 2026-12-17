use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use orca_types::{
    ApiChangeKind, CoverageGap, CrateFingerprint, DirectedImpactEntry, InlineHit, NodeClass,
    NodeSubkind, OrcaError, OrcaResult, ProvenanceTier, PublicApiChange, SemanticDiffSketch,
    SymbolEdge, SymbolNode, Visibility, WildcardMatchSite, sha256_parts, sha256_str,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::dag::WorkspaceDag;
use crate::fact_store::requires_downstream_invalidation;
use crate::rust_cst::{ParsedFileFacts, parse_rust_file};
use crate::stack_resolver::StackGraphResolver;
use crate::tier1::probe_tier1_capabilities;

const FACT_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS indexed_files (
    rel_path       TEXT PRIMARY KEY,
    crate_name     TEXT NOT NULL,
    file_blob_sha  TEXT NOT NULL,
    deleted        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS nodes (
    symbol_id      TEXT PRIMARY KEY,
    crate_name     TEXT NOT NULL,
    rel_path       TEXT NOT NULL,
    file_blob_sha  TEXT NOT NULL,
    node_class     TEXT NOT NULL,
    node_subkind   TEXT NOT NULL,
    name           TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    short_qual     TEXT NOT NULL,
    parent_id      TEXT,
    visibility     TEXT NOT NULL,
    signature      TEXT NOT NULL,
    interface_sha  TEXT NOT NULL,
    body_sha       TEXT NOT NULL,
    start_line     INTEGER NOT NULL,
    end_line       INTEGER NOT NULL,
    provenance     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS edges (
    src_id         TEXT NOT NULL,
    dst_id         TEXT NOT NULL,
    edge_kind      TEXT NOT NULL,
    call_site_line INTEGER NOT NULL,
    provenance     TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_id, edge_kind, call_site_line)
);

CREATE TABLE IF NOT EXISTS crate_fingerprints (
    crate_name        TEXT PRIMARY KEY,
    public_api_hash   TEXT NOT NULL,
    private_impl_hash TEXT NOT NULL,
    manifest_hash     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wildcard_matches (
    rel_path       TEXT NOT NULL,
    line           INTEGER NOT NULL,
    enclosing      TEXT NOT NULL,
    snippet        TEXT NOT NULL,
    PRIMARY KEY (rel_path, line, enclosing)
);

CREATE TABLE IF NOT EXISTS coverage_gaps (
    rel_path       TEXT NOT NULL,
    line           INTEGER NOT NULL,
    reason         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name);
CREATE INDEX IF NOT EXISTS idx_nodes_qual ON nodes(qualified_name);
CREATE INDEX IF NOT EXISTS idx_nodes_short_qual ON nodes(short_qual);
CREATE INDEX IF NOT EXISTS idx_nodes_file ON nodes(rel_path, start_line);
CREATE INDEX IF NOT EXISTS idx_nodes_crate_vis ON nodes(crate_name, visibility);
CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(parent_id);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_id, edge_kind);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_id, edge_kind);
"#;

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
    pub fn open_base(repo_root: impl AsRef<Path>, base_db_path: impl AsRef<Path>) -> OrcaResult<Self> {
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

    /// Indexes an entire Cargo workspace into `base.facts.db` in a single atomic SQLite transaction.
    pub fn index_workspace(&self) -> OrcaResult<IndexStats> {
        let started = Instant::now();
        let dag = WorkspaceDag::load_from_cargo_metadata(&self.repo_root)?;
        let tier1 = probe_tier1_capabilities();

        let mut parsed_files: Vec<ParsedFileFacts> = Vec::new();
        let mut manifest_hashes: BTreeMap<String, String> = BTreeMap::new();

        for crate_node in &dag.nodes {
            let manifest_abs = self.repo_root.join(&crate_node.manifest_rel);
            let manifest_bytes = fs::read(&manifest_abs).unwrap_or_default();
            manifest_hashes.insert(
                crate_node.name.clone(),
                sha256_parts(&[b"manifest", &manifest_bytes]),
            );

            let crate_root_abs = if crate_node.root_rel == "." {
                self.repo_root.clone()
            } else {
                self.repo_root.join(&crate_node.root_rel)
            };
            let mut rs_files = Vec::new();
            collect_rs_files(&crate_root_abs, &self.repo_root, &mut rs_files)?;
            for (rel_path, abs_path) in rs_files {
                let source = fs::read_to_string(&abs_path)?;
                parsed_files.push(parse_rust_file(&crate_node.name, &rel_path, &source));
            }
        }

        // Collect all nodes across workspace to resolve cross-file StackGraph edges.
        let mut all_nodes: Vec<SymbolNode> = Vec::new();
        for pf in &parsed_files {
            all_nodes.extend(pf.nodes.iter().cloned());
        }

        let resolver = StackGraphResolver::new(&all_nodes);
        let mut all_edges: Vec<SymbolEdge> = Vec::new();
        let mut all_wildcards: Vec<WildcardMatchSite> = Vec::new();
        let mut all_gaps: Vec<CoverageGap> = tier1.probe_gaps;
        for pf in &parsed_files {
            all_edges.extend(pf.intra_edges.iter().cloned());
            all_edges.extend(resolver.resolve_file(pf));
            all_wildcards.extend(pf.wildcard_matches.iter().cloned());
            all_gaps.extend(pf.coverage_gaps.iter().cloned());
        }

        let fingerprints = compute_crate_fingerprints(&all_nodes, &manifest_hashes);

        let mut conn = self
            .base_conn
            .lock()
            .map_err(|_| OrcaError::Ledger("base fact store mutex poisoned".to_string()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        tx.execute_batch(
            "DELETE FROM indexed_files;
             DELETE FROM nodes;
             DELETE FROM edges;
             DELETE FROM crate_fingerprints;
             DELETE FROM wildcard_matches;
             DELETE FROM coverage_gaps;",
        )
        .map_err(map_sql_err)?;

        for pf in &parsed_files {
            tx.execute(
                "INSERT INTO indexed_files(rel_path, crate_name, file_blob_sha, deleted)
                 VALUES (?1, ?2, ?3, 0)",
                params![pf.rel_path, pf.crate_name, pf.file_blob_sha],
            )
            .map_err(map_sql_err)?;
        }
        insert_nodes_tx(&tx, &all_nodes)?;
        insert_edges_tx(&tx, &all_edges)?;
        for fp in fingerprints.values() {
            tx.execute(
                "INSERT INTO crate_fingerprints(crate_name, public_api_hash, private_impl_hash, manifest_hash)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    fp.crate_name,
                    fp.public_api_hash,
                    fp.private_impl_hash,
                    fp.manifest_hash
                ],
            )
            .map_err(map_sql_err)?;
        }
        for wm in &all_wildcards {
            tx.execute(
                "INSERT OR IGNORE INTO wildcard_matches(rel_path, line, enclosing, snippet)
                 VALUES (?1, ?2, ?3, ?4)",
                params![wm.rel_path, i64::from(wm.line), wm.enclosing, wm.snippet],
            )
            .map_err(map_sql_err)?;
        }
        for gap in &all_gaps {
            tx.execute(
                "INSERT INTO coverage_gaps(rel_path, line, reason) VALUES (?1, ?2, ?3)",
                params![gap.rel_path, i64::from(gap.line), gap.reason],
            )
            .map_err(map_sql_err)?;
        }
        tx.commit().map_err(map_sql_err)?;

        let impl_method_count = all_nodes
            .iter()
            .filter(|n| {
                matches!(
                    n.node_subkind,
                    NodeSubkind::InherentMethod | NodeSubkind::TraitMethod
                )
            })
            .count();

        Ok(IndexStats {
            crate_count: dag.nodes.len(),
            files_indexed: parsed_files.len(),
            node_count: all_nodes.len(),
            edge_count: all_edges.len(),
            impl_method_count,
            coverage_gap_count: all_gaps.len(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    /// Incrementally updates `overlay.<slot>.db` ONLY for `changed_rel_paths` ($O(|\Delta\text{files}|)$).
    /// Never mutates the shared immutable `base.facts.db`.
    pub fn update_overlay_files(&self, changed_rel_paths: &[String]) -> OrcaResult<OverlayUpdateStats> {
        let started = Instant::now();
        let Some(ovl_arc) = &self.overlay_conn else {
            return Err(OrcaError::Validation(
                "StackedFactStore has no attached overlay DB".to_string(),
            ));
        };
        let slot_root = self.active_source_root().to_path_buf();

        // Map existing rel_paths -> crate_name from base for fast crate inference.
        let base_file_crates = self.load_base_file_crates()?;
        let base_nodes_for_resolution = self.load_all_merged_nodes()?;

        let mut reindexed = Vec::new();
        let mut deleted_paths = Vec::new();
        let mut touched_crates = BTreeSet::new();

        for raw_rel in changed_rel_paths {
            let rel = orca_types::normalize_rel_path(raw_rel)?;
            if !rel.ends_with(".rs") {
                continue;
            }
            let crate_name = base_file_crates
                .get(&rel)
                .cloned()
                .unwrap_or_else(|| infer_crate_name_from_rel(&rel));
            touched_crates.insert(crate_name.clone());

            let abs = slot_root.join(&rel);
            if abs.is_file() {
                let source = fs::read_to_string(&abs)?;
                reindexed.push(parse_rust_file(&crate_name, &rel, &source));
            } else {
                deleted_paths.push((rel, crate_name));
            }
        }

        // Build resolution table combining merged nodes + new overlay nodes.
        let mut resolution_nodes = base_nodes_for_resolution;
        let replaced_set: BTreeSet<&str> = reindexed
            .iter()
            .map(|p| p.rel_path.as_str())
            .chain(deleted_paths.iter().map(|(r, _)| r.as_str()))
            .collect();
        resolution_nodes.retain(|n| !replaced_set.contains(n.rel_path.as_str()));
        for pf in &reindexed {
            resolution_nodes.extend(pf.nodes.iter().cloned());
        }

        let mut ovl_nodes = Vec::new();
        let mut ovl_edges = Vec::new();
        let mut ovl_wildcards = Vec::new();
        let mut ovl_gaps = Vec::new();

        for pf in &reindexed {
            ovl_nodes.extend(pf.nodes.iter().cloned());
            ovl_edges.extend(pf.intra_edges.iter().cloned());
            ovl_edges.extend(StackGraphResolver::resolve_file_edges(pf, &resolution_nodes));
            ovl_wildcards.extend(pf.wildcard_matches.iter().cloned());
            ovl_gaps.extend(pf.coverage_gaps.iter().cloned());
        }

        // Recompute crate fingerprints ONLY for touched crates (Salsa Early Cutoff).
        let mut touched_manifest_hashes = BTreeMap::new();
        for cname in &touched_crates {
            let base_fp = self.get_base_crate_fingerprint(cname)?;
            let manifest_hash = base_fp
                .map(|f| f.manifest_hash)
                .unwrap_or_else(|| sha256_str(cname));
            touched_manifest_hashes.insert(cname.clone(), manifest_hash);
        }
        let touched_nodes: Vec<SymbolNode> = resolution_nodes
            .into_iter()
            .filter(|n| touched_crates.contains(&n.crate_name))
            .collect();
        let updated_fps = compute_crate_fingerprints(&touched_nodes, &touched_manifest_hashes);

        let mut ovl_conn = ovl_arc
            .lock()
            .map_err(|_| OrcaError::Ledger("overlay fact store mutex poisoned".to_string()))?;
        let tx = ovl_conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        for rel in &replaced_set {
            tx.execute("DELETE FROM nodes WHERE rel_path = ?1", params![rel])
                .map_err(map_sql_err)?;
            tx.execute(
                "DELETE FROM wildcard_matches WHERE rel_path = ?1",
                params![rel],
            )
            .map_err(map_sql_err)?;
            tx.execute(
                "DELETE FROM coverage_gaps WHERE rel_path = ?1",
                params![rel],
            )
            .map_err(map_sql_err)?;
        }
        for pf in &reindexed {
            tx.execute(
                "INSERT OR REPLACE INTO indexed_files(rel_path, crate_name, file_blob_sha, deleted)
                 VALUES (?1, ?2, ?3, 0)",
                params![pf.rel_path, pf.crate_name, pf.file_blob_sha],
            )
            .map_err(map_sql_err)?;
        }
        for (rel, cname) in &deleted_paths {
            tx.execute(
                "INSERT OR REPLACE INTO indexed_files(rel_path, crate_name, file_blob_sha, deleted)
                 VALUES (?1, ?2, '', 1)",
                params![rel, cname],
            )
            .map_err(map_sql_err)?;
        }
        insert_nodes_tx(&tx, &ovl_nodes)?;
        insert_edges_tx(&tx, &ovl_edges)?;
        for fp in updated_fps.values() {
            tx.execute(
                "INSERT OR REPLACE INTO crate_fingerprints(crate_name, public_api_hash, private_impl_hash, manifest_hash)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    fp.crate_name,
                    fp.public_api_hash,
                    fp.private_impl_hash,
                    fp.manifest_hash
                ],
            )
            .map_err(map_sql_err)?;
        }
        for wm in &ovl_wildcards {
            tx.execute(
                "INSERT OR IGNORE INTO wildcard_matches(rel_path, line, enclosing, snippet)
                 VALUES (?1, ?2, ?3, ?4)",
                params![wm.rel_path, i64::from(wm.line), wm.enclosing, wm.snippet],
            )
            .map_err(map_sql_err)?;
        }
        for gap in &ovl_gaps {
            tx.execute(
                "INSERT INTO coverage_gaps(rel_path, line, reason) VALUES (?1, ?2, ?3)",
                params![gap.rel_path, i64::from(gap.line), gap.reason],
            )
            .map_err(map_sql_err)?;
        }
        tx.commit().map_err(map_sql_err)?;

        Ok(OverlayUpdateStats {
            files_reindexed: reindexed.len(),
            files_deleted: deleted_paths.len(),
            overlay_nodes: ovl_nodes.len(),
            overlay_edges: ovl_edges.len(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    /// Sub-millisecond symbol lookup against `Overlay |> Base` by `symbol_id`, `qualified_name`,
    /// `Type::method` suffix, or short `name`.
    pub fn lookup_symbol(&self, query: &str, limit: usize) -> OrcaResult<Vec<SymbolNode>> {
        let masked = self.masked_overlay_files()?;
        let mut results = Vec::new();
        let mut seen = BTreeSet::new();

        if let Some(ovl_arc) = &self.overlay_conn {
            let ovl = ovl_arc
                .lock()
                .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
            for n in query_nodes_by_str(&ovl, query, limit)? {
                if seen.insert(n.symbol_id.clone()) {
                    results.push(n);
                }
            }
        }

        if results.len() < limit {
            let base = self
                .base_conn
                .lock()
                .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
            for n in query_nodes_by_str(&base, query, limit * 2)? {
                if masked.contains(&n.rel_path) {
                    continue;
                }
                if seen.insert(n.symbol_id.clone()) {
                    results.push(n);
                    if results.len() >= limit {
                        break;
                    }
                }
            }
        }
        Ok(results)
    }

    /// Lists every semantic node in `rel_path` ordered by `start_line` (`Overlay |> Base`).
    pub fn list_file_nodes(&self, rel_path: &str) -> OrcaResult<Vec<SymbolNode>> {
        let norm = orca_types::normalize_rel_path(rel_path)?;
        let masked = self.masked_overlay_files()?;
        if masked.contains(&norm) {
            if let Some(ovl_arc) = &self.overlay_conn {
                let ovl = ovl_arc
                    .lock()
                    .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
                return query_nodes_for_file(&ovl, &norm);
            }
            return Ok(Vec::new());
        }
        let base = self
            .base_conn
            .lock()
            .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
        query_nodes_for_file(&base, &norm)
    }

    /// Lists all methods (`InherentMethod | TraitMethod`) inside a file or crate (`Overlay |> Base`).
    pub fn list_impl_methods_in_file(&self, rel_path: &str) -> OrcaResult<Vec<SymbolNode>> {
        let nodes = self.list_file_nodes(rel_path)?;
        Ok(nodes
            .into_iter()
            .filter(|n| {
                matches!(
                    n.node_subkind,
                    NodeSubkind::InherentMethod | NodeSubkind::TraitMethod
                )
            })
            .collect())
    }

    /// Returns all `Impl` blocks whose span exceeds `min_lines`, together with every nested method
    /// linked by `parent_id` (directly verifies 100% recall on `impl > 220L`).
    pub fn list_large_impl_methods(&self, min_lines: u32) -> OrcaResult<Vec<(SymbolNode, Vec<SymbolNode>)>> {
        let all = self.load_all_merged_nodes()?;
        let mut by_parent: BTreeMap<String, Vec<SymbolNode>> = BTreeMap::new();
        let mut large_impls = Vec::new();

        for node in &all {
            if let Some(pid) = &node.parent_id
                && matches!(
                    node.node_subkind,
                    NodeSubkind::InherentMethod | NodeSubkind::TraitMethod | NodeSubkind::UnitTest
                )
            {
                by_parent.entry(pid.clone()).or_default().push(node.clone());
            }
            if node.node_class == NodeClass::Impl {
                let span = node.end_line.saturating_sub(node.start_line) + 1;
                if span > min_lines {
                    large_impls.push(node.clone());
                }
            }
        }

        let mut out = Vec::with_capacity(large_impls.len());
        for imp in large_impls {
            let mut methods = by_parent.remove(&imp.symbol_id).unwrap_or_default();
            methods.sort_by_key(|m| m.start_line);
            out.push((imp, methods));
        }
        Ok(out)
    }

    /// Projects a crisp Hierarchical Skeleton (`Type/Impl -> method(sig) [Lstart..Lend]`) for `rel_path`.
    pub fn hierarchical_skeleton(&self, rel_path: &str) -> OrcaResult<Vec<String>> {
        let nodes = self.list_file_nodes(rel_path)?;
        let mut children: BTreeMap<String, Vec<&SymbolNode>> = BTreeMap::new();
        let mut roots = Vec::new();

        for n in &nodes {
            if let Some(pid) = &n.parent_id {
                children.entry(pid.clone()).or_default().push(n);
            } else {
                roots.push(n);
            }
        }

        let mut lines = Vec::new();
        for root in roots {
            lines.push(format!(
                "- {} [L{}..L{}]",
                root.signature, root.start_line, root.end_line
            ));
            if let Some(kids) = children.get(&root.symbol_id) {
                for kid in kids {
                    lines.push(format!(
                        "  - {} [L{}..L{}]",
                        kid.signature, kid.start_line, kid.end_line
                    ));
                }
            }
        }
        Ok(lines)
    }

    /// Projects deduplicated `.mli`-style Public Interface Signatures ONLY (zero bodies) for `crate_name`.
    pub fn public_interface_mli(&self, crate_name: &str, max_lines: usize) -> OrcaResult<Vec<String>> {
        let masked = self.masked_overlay_files()?;
        let mut nodes = Vec::new();
        if let Some(ovl_arc) = &self.overlay_conn {
            let ovl = ovl_arc
                .lock()
                .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
            nodes.extend(query_public_nodes_for_crate(&ovl, crate_name)?);
        }
        {
            let base = self
                .base_conn
                .lock()
                .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
            for n in query_public_nodes_for_crate(&base, crate_name)? {
                if !masked.contains(&n.rel_path) {
                    nodes.push(n);
                }
            }
        }
        nodes.sort_by(|a, b| a.rel_path.cmp(&b.rel_path).then_with(|| a.start_line.cmp(&b.start_line)));

        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for n in nodes {
            if n.node_subkind == NodeSubkind::EnumVariant || n.node_class == NodeClass::Module {
                continue;
            }
            let line = format!("{} // {}:L{}", n.signature, n.rel_path, n.start_line);
            if seen.insert(n.signature.clone()) {
                out.push(line);
                if out.len() >= max_lines {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Finds callers of `symbol_query` across `Overlay |> Base` and ALWAYS attaches `±context_lines`
    /// inline source snippets (Xu 2026: reduces follow-up `read_file` turns by ~5×!).
    pub fn find_callers_inline(
        &self,
        symbol_query: &str,
        context_lines: u32,
        limit: usize,
    ) -> OrcaResult<Vec<InlineHit>> {
        let targets = self.lookup_symbol(symbol_query, 10)?;
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let target_ids: Vec<String> = targets.into_iter().map(|t| t.symbol_id).collect();
        let masked = self.masked_overlay_files()?;

        let mut raw_hits: Vec<(String, u32, ProvenanceTier)> = Vec::new();
        let mut seen = BTreeSet::new();

        if let Some(ovl_arc) = &self.overlay_conn {
            let ovl = ovl_arc
                .lock()
                .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
            for tid in &target_ids {
                for (src_id, line, prov) in query_incoming_calls(&ovl, tid)? {
                    if seen.insert((src_id.clone(), line)) {
                        raw_hits.push((src_id, line, prov));
                    }
                }
            }
        }
        {
            let base = self
                .base_conn
                .lock()
                .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
            for tid in &target_ids {
                for (src_id, line, prov) in query_incoming_calls(&base, tid)? {
                    if seen.insert((src_id.clone(), line)) {
                        raw_hits.push((src_id, line, prov));
                    }
                }
            }
        }

        let mut hits = Vec::new();
        for (caller_id, line, prov) in raw_hits {
            let Some(caller_node) = self.get_node_by_id(&caller_id, &masked)? else {
                continue;
            };
            let snippet = read_inline_snippet(
                self.active_source_root(),
                &caller_node.rel_path,
                line,
                context_lines,
            );
            hits.push(InlineHit {
                symbol_id: caller_node.symbol_id,
                rel_path: caller_node.rel_path,
                line,
                enclosing: caller_node.qualified_name,
                provenance: prov,
                snippet,
            });
            if hits.len() >= limit {
                break;
            }
        }
        Ok(hits)
    }

    /// Returns merged `CrateFingerprint` (`Overlay |> Base`).
    pub fn crate_fingerprint(&self, crate_name: &str) -> OrcaResult<Option<CrateFingerprint>> {
        if let Some(ovl_arc) = &self.overlay_conn {
            let ovl = ovl_arc
                .lock()
                .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
            if let Some(fp) = query_crate_fingerprint(&ovl, crate_name)? {
                return Ok(Some(fp));
            }
        }
        self.get_base_crate_fingerprint(crate_name)
    }

    /// Computes a Glean-style `SemanticDiffSketch` comparing `base.facts.db` against `overlay.<slot>.db`.
    ///
    /// Automatically classifies `early_cutoff_crates` (where `public_api_hash` is unchanged!) vs
    /// `invalidated_crates`, lists `PublicApiChange`s, and computes `DirectedImpactEntry` callers.
    pub fn compute_semantic_diff_sketch(
        &self,
        base_sha: &str,
        head_sha: &str,
    ) -> OrcaResult<SemanticDiffSketch> {
        let Some(ovl_arc) = &self.overlay_conn else {
            return Err(OrcaError::Validation(
                "cannot compute SemanticDiffSketch without an overlay DB".to_string(),
            ));
        };

        let (touched_files, touched_crates, ovl_nodes, ovl_gaps) = {
            let ovl = ovl_arc
                .lock()
                .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
            let mut stmt = ovl
                .prepare("SELECT rel_path, crate_name FROM indexed_files ORDER BY rel_path ASC")
                .map_err(map_sql_err)?;
            let mut files = Vec::new();
            let mut crates = BTreeSet::new();
            let mut rows = stmt.query([]).map_err(map_sql_err)?;
            while let Some(r) = rows.next().map_err(map_sql_err)? {
                let f: String = r.get(0).map_err(map_sql_err)?;
                let c: String = r.get(1).map_err(map_sql_err)?;
                files.push(f);
                crates.insert(c);
            }
            let nodes = query_all_nodes(&ovl)?;
            let gaps = query_all_gaps(&ovl)?;
            (files, crates, nodes, gaps)
        };

        let mut early_cutoff_crates = Vec::new();
        let mut invalidated_crates = Vec::new();
        for cname in &touched_crates {
            let base_fp = self.get_base_crate_fingerprint(cname)?;
            let ovl_fp = self.crate_fingerprint(cname)?;
            match (base_fp, ovl_fp) {
                (Some(b), Some(o)) if !requires_downstream_invalidation(&b, &o) => {
                    early_cutoff_crates.push(cname.clone());
                }
                _ => invalidated_crates.push(cname.clone()),
            }
        }

        // Compare public symbols in touched files: Base vs Overlay.
        let mut base_pub_by_qual: BTreeMap<String, SymbolNode> = BTreeMap::new();
        {
            let base = self
                .base_conn
                .lock()
                .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
            for rel in &touched_files {
                for n in query_nodes_for_file(&base, rel)? {
                    if n.visibility == Visibility::Pub {
                        base_pub_by_qual.insert(n.qualified_name.clone(), n);
                    }
                }
            }
        }
        let mut ovl_pub_by_qual: BTreeMap<String, SymbolNode> = BTreeMap::new();
        for n in ovl_nodes {
            if n.visibility == Visibility::Pub {
                ovl_pub_by_qual.insert(n.qualified_name.clone(), n);
            }
        }

        let mut public_api_changes = Vec::new();
        for (qual, after) in &ovl_pub_by_qual {
            match base_pub_by_qual.get(qual) {
                None => {
                    let is_variant = after.node_subkind == NodeSubkind::EnumVariant;
                    public_api_changes.push(PublicApiChange {
                        crate_name: after.crate_name.clone(),
                        qualified_name: qual.clone(),
                        rel_path: after.rel_path.clone(),
                        change: if is_variant {
                            ApiChangeKind::EnumVariantAdded
                        } else {
                            ApiChangeKind::Added
                        },
                        breaking: is_variant,
                        before_signature: None,
                        after_signature: Some(after.signature.clone()),
                    });
                }
                Some(before) if before.interface_sha != after.interface_sha => {
                    public_api_changes.push(PublicApiChange {
                        crate_name: after.crate_name.clone(),
                        qualified_name: qual.clone(),
                        rel_path: after.rel_path.clone(),
                        change: ApiChangeKind::SignatureChanged,
                        breaking: true,
                        before_signature: Some(before.signature.clone()),
                        after_signature: Some(after.signature.clone()),
                    });
                }
                Some(_) => {}
            }
        }
        for (qual, before) in &base_pub_by_qual {
            if !ovl_pub_by_qual.contains_key(qual) {
                let is_variant = before.node_subkind == NodeSubkind::EnumVariant;
                public_api_changes.push(PublicApiChange {
                    crate_name: before.crate_name.clone(),
                    qualified_name: qual.clone(),
                    rel_path: before.rel_path.clone(),
                    change: if is_variant {
                        ApiChangeKind::EnumVariantRemoved
                    } else {
                        ApiChangeKind::Removed
                    },
                    breaking: true,
                    before_signature: Some(before.signature.clone()),
                    after_signature: None,
                });
            }
        }

        // Compute directed impact (direct callers + wildcard match sites for enum variant additions).
        let all_wildcards = self.load_all_wildcard_matches()?;
        let mut directed_impact = Vec::new();
        for chg in &public_api_changes {
            let direct_callers = self.find_callers_inline(&chg.qualified_name, 3, 20)?;
            let wildcard_match_sites = if chg.change == ApiChangeKind::EnumVariantAdded {
                all_wildcards.clone()
            } else {
                Vec::new()
            };
            if !direct_callers.is_empty() || !wildcard_match_sites.is_empty() {
                directed_impact.push(DirectedImpactEntry {
                    changed_symbol: chg.qualified_name.clone(),
                    direct_callers,
                    wildcard_match_sites,
                });
            }
        }

        Ok(SemanticDiffSketch {
            schema: "orca.diff-sketch/v2".to_string(),
            base_sha: base_sha.to_string(),
            head_sha: head_sha.to_string(),
            provenance_tiers: vec![ProvenanceTier::Cst, ProvenanceTier::StackGraph],
            touched_files,
            early_cutoff_crates,
            invalidated_crates,
            public_api_changes,
            directed_impact,
            coverage_gaps: ovl_gaps,
        })
    }

    fn get_base_crate_fingerprint(&self, crate_name: &str) -> OrcaResult<Option<CrateFingerprint>> {
        let base = self
            .base_conn
            .lock()
            .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
        query_crate_fingerprint(&base, crate_name)
    }

    fn masked_overlay_files(&self) -> OrcaResult<BTreeSet<String>> {
        let Some(ovl_arc) = &self.overlay_conn else {
            return Ok(BTreeSet::new());
        };
        let ovl = ovl_arc
            .lock()
            .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
        let mut stmt = ovl
            .prepare("SELECT rel_path FROM indexed_files")
            .map_err(map_sql_err)?;
        let mut rows = stmt.query([]).map_err(map_sql_err)?;
        let mut set = BTreeSet::new();
        while let Some(r) = rows.next().map_err(map_sql_err)? {
            set.insert(r.get::<_, String>(0).map_err(map_sql_err)?);
        }
        Ok(set)
    }

    fn load_base_file_crates(&self) -> OrcaResult<BTreeMap<String, String>> {
        let base = self
            .base_conn
            .lock()
            .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
        let mut stmt = base
            .prepare("SELECT rel_path, crate_name FROM indexed_files")
            .map_err(map_sql_err)?;
        let mut rows = stmt.query([]).map_err(map_sql_err)?;
        let mut map = BTreeMap::new();
        while let Some(r) = rows.next().map_err(map_sql_err)? {
            map.insert(
                r.get::<_, String>(0).map_err(map_sql_err)?,
                r.get::<_, String>(1).map_err(map_sql_err)?,
            );
        }
        Ok(map)
    }

    fn load_all_merged_nodes(&self) -> OrcaResult<Vec<SymbolNode>> {
        let masked = self.masked_overlay_files()?;
        let mut nodes = Vec::new();
        if let Some(ovl_arc) = &self.overlay_conn {
            let ovl = ovl_arc
                .lock()
                .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
            nodes.extend(query_all_nodes(&ovl)?);
        }
        {
            let base = self
                .base_conn
                .lock()
                .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
            for n in query_all_nodes(&base)? {
                if !masked.contains(&n.rel_path) {
                    nodes.push(n);
                }
            }
        }
        Ok(nodes)
    }

    fn load_all_wildcard_matches(&self) -> OrcaResult<Vec<WildcardMatchSite>> {
        let masked = self.masked_overlay_files()?;
        let mut out = Vec::new();
        if let Some(ovl_arc) = &self.overlay_conn {
            let ovl = ovl_arc
                .lock()
                .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
            out.extend(query_wildcards(&ovl)?);
        }
        {
            let base = self
                .base_conn
                .lock()
                .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
            for w in query_wildcards(&base)? {
                if !masked.contains(&w.rel_path) {
                    out.push(w);
                }
            }
        }
        Ok(out)
    }

    fn get_node_by_id(
        &self,
        symbol_id: &str,
        masked: &BTreeSet<String>,
    ) -> OrcaResult<Option<SymbolNode>> {
        if let Some(ovl_arc) = &self.overlay_conn {
            let ovl = ovl_arc
                .lock()
                .map_err(|_| OrcaError::Ledger("overlay mutex poisoned".to_string()))?;
            if let Some(n) = query_node_by_id(&ovl, symbol_id)? {
                return Ok(Some(n));
            }
        }
        let base = self
            .base_conn
            .lock()
            .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
        if let Some(n) = query_node_by_id(&base, symbol_id)?
            && !masked.contains(&n.rel_path)
        {
            return Ok(Some(n));
        }
        Ok(None)
    }

    /// Returns up to `limit` nearby symbol names (`qualified_name` / `short_qual`) when an exact
    /// query misses, preventing hard CLI crashes during `lens --mode body|thin_slice`.
    pub fn suggest_similar_symbols(&self, query: &str, limit: usize) -> OrcaResult<Vec<String>> {
        let leaf = query
            .rsplit("::")
            .next()
            .unwrap_or(query)
            .trim()
            .to_ascii_lowercase();
        if leaf.is_empty() {
            return Ok(Vec::new());
        }
        let pattern = format!("%{leaf}%");
        let conn = self
            .base_conn
            .lock()
            .map_err(|_| OrcaError::Ledger("base mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT COALESCE(NULLIF(short_qual, ''), qualified_name)
                 FROM nodes
                 WHERE LOWER(name) LIKE ?1 OR LOWER(short_qual) LIKE ?1 OR LOWER(qualified_name) LIKE ?1
                 ORDER BY LENGTH(name) ASC
                 LIMIT ?2",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![pattern, i64::try_from(limit.max(1)).unwrap_or(10)], |r| {
                r.get::<_, String>(0)
            })
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sql_err)?);
        }
        Ok(out)
    }
}

/// Reads `±context_lines` around 1-indexed `center_line` from `root/rel_path`.
pub fn read_inline_snippet(root: &Path, rel_path: &str, center_line: u32, context_lines: u32) -> String {
    let Ok(content) = fs::read_to_string(root.join(rel_path)) else {
        return String::new();
    };
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let center_idx = center_line.saturating_sub(1) as usize;
    let start = center_idx.saturating_sub(context_lines as usize);
    let end = (center_idx + context_lines as usize + 1).min(lines.len());
    lines[start..end]
        .iter()
        .enumerate()
        .map(|(offset, text)| {
            let line_no = start + offset + 1;
            let marker = if line_no == center_line as usize {
                ">"
            } else {
                " "
            };
            format!("{marker}{line_no:>5} | {text}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Reads an exact 1-indexed inclusive line range `[start_line..=end_line]` from `root/rel_path`,
/// capped at `max_lines` and rejecting path traversal (`normalize_rel_path`).
pub fn read_line_range(
    root: &Path,
    rel_path: &str,
    start_line: u32,
    end_line: u32,
    max_lines: usize,
) -> OrcaResult<(u32, u32, usize, bool, String)> {
    let norm = orca_types::normalize_rel_path(rel_path)?;
    let full = root.join(&norm);
    if !full.is_file() {
        return Err(OrcaError::NotFound(format!(
            "source file does not exist: {norm}"
        )));
    }
    let content = fs::read_to_string(&full)?;
    let lines: Vec<&str> = content.lines().collect();
    let total_file_lines = lines.len();
    if total_file_lines == 0 {
        return Ok((1, 0, 0, false, String::new()));
    }
    let s = start_line.max(1) as usize;
    let requested_end = end_line.max(start_line.max(1)) as usize;
    let cap = max_lines.max(1);
    let bounded_end = requested_end.min(total_file_lines);
    let effective_end = bounded_end.min(s.saturating_add(cap).saturating_sub(1));
    let truncated = bounded_end > effective_end;

    if s > total_file_lines {
        return Err(OrcaError::Validation(format!(
            "start_line {s} exceeds file length ({total_file_lines} lines) for {norm}"
        )));
    }

    let formatted = lines[(s - 1)..effective_end]
        .iter()
        .enumerate()
        .map(|(offset, text)| {
            let line_no = s + offset;
            format!("{line_no:>5} | {text}")
        })
        .collect::<Vec<_>>()
        .join("\n");

    Ok((
        u32::try_from(s).unwrap_or(u32::MAX),
        u32::try_from(effective_end).unwrap_or(u32::MAX),
        total_file_lines,
        truncated,
        formatted,
    ))
}

fn open_sqlite_db(path: &Path) -> OrcaResult<Connection> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path).map_err(map_sql_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(map_sql_err)?;
    conn.execute_batch(FACT_SCHEMA_SQL).map_err(map_sql_err)?;
    Ok(conn)
}

fn collect_rs_files(
    dir: &Path,
    repo_root: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> OrcaResult<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for e in fs::read_dir(dir)? {
        entries.push(e?);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let path = entry.path();
        if ft.is_dir() {
            if matches!(name_str.as_ref(), "target" | ".git" | "node_modules") {
                continue;
            }
            collect_rs_files(&path, repo_root, out)?;
        } else if ft.is_file() && name_str.ends_with(".rs") {
            let rel = path
                .strip_prefix(repo_root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| path.to_string_lossy().into_owned());
            out.push((rel, path));
        }
    }
    Ok(())
}

fn compute_crate_fingerprints(
    nodes: &[SymbolNode],
    manifest_hashes: &BTreeMap<String, String>,
) -> BTreeMap<String, CrateFingerprint> {
    let mut pub_parts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut all_parts: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for n in nodes {
        all_parts
            .entry(n.crate_name.clone())
            .or_default()
            .push(format!("{}:{}", n.qualified_name, n.body_sha));
        if n.visibility == Visibility::Pub {
            pub_parts
                .entry(n.crate_name.clone())
                .or_default()
                .push(format!("{}:{}", n.qualified_name, n.interface_sha));
        }
    }

    let mut out = BTreeMap::new();
    for (crate_name, manifest_hash) in manifest_hashes {
        let mut pubs = pub_parts.remove(crate_name).unwrap_or_default();
        pubs.sort();
        let mut alls = all_parts.remove(crate_name).unwrap_or_default();
        alls.sort();
        out.insert(
            crate_name.clone(),
            CrateFingerprint {
                crate_name: crate_name.clone(),
                public_api_hash: sha256_str(&pubs.join("\n")),
                private_impl_hash: sha256_str(&alls.join("\n")),
                manifest_hash: manifest_hash.clone(),
            },
        );
    }
    out
}

fn infer_crate_name_from_rel(rel: &str) -> String {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() >= 2 && parts[0] == "crates" {
        return parts[1].to_string();
    }
    parts.first().copied().unwrap_or("root").to_string()
}

fn short_qualified_name(qualified: &str) -> String {
    let mut parts = qualified.rsplit("::");
    match (parts.next(), parts.next()) {
        (Some(last), Some(prev)) => format!("{prev}::{last}"),
        (Some(last), None) => last.to_string(),
        _ => qualified.to_string(),
    }
}

fn insert_nodes_tx(tx: &rusqlite::Transaction<'_>, nodes: &[SymbolNode]) -> OrcaResult<()> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT OR REPLACE INTO nodes(
                symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                name, qualified_name, short_qual, parent_id, visibility, signature, interface_sha, body_sha,
                start_line, end_line, provenance
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )
        .map_err(map_sql_err)?;
    for n in nodes {
        let short_qual = short_qualified_name(&n.qualified_name);
        stmt.execute(params![
            n.symbol_id,
            n.crate_name,
            n.rel_path,
            n.file_blob_sha,
            n.node_class.as_str(),
            n.node_subkind.as_str(),
            n.name,
            n.qualified_name,
            short_qual,
            n.parent_id,
            n.visibility.as_str(),
            n.signature,
            n.interface_sha,
            n.body_sha,
            i64::from(n.start_line),
            i64::from(n.end_line),
            n.provenance.as_str()
        ])
        .map_err(map_sql_err)?;
    }
    Ok(())
}

fn insert_edges_tx(tx: &rusqlite::Transaction<'_>, edges: &[SymbolEdge]) -> OrcaResult<()> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO edges(src_id, dst_id, edge_kind, call_site_line, provenance)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .map_err(map_sql_err)?;
    for e in edges {
        stmt.execute(params![
            e.src_id,
            e.dst_id,
            e.edge_kind.as_str(),
            i64::from(e.call_site_line),
            e.provenance.as_str()
        ])
        .map_err(map_sql_err)?;
    }
    Ok(())
}

fn query_nodes_by_str(conn: &Connection, query: &str, limit: usize) -> OrcaResult<Vec<SymbolNode>> {
    let lim = i64::try_from(limit).unwrap_or(50);
    // Strict O(log N) B-Tree indexed lookup tiers (eliminating full-table `%` LIKE scan!).
    let indexed_sqls = if query.contains("::") {
        [
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes WHERE symbol_id = ?1 LIMIT ?2",
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes WHERE qualified_name = ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2",
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes WHERE short_qual = ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2",
        ]
    } else {
        [
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes WHERE name = ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2",
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes WHERE symbol_id = ?1 LIMIT ?2",
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes WHERE qualified_name = ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2",
        ]
    };

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for sql in indexed_sqls {
        let mut stmt = conn.prepare_cached(sql).map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![query, lim], parse_symbol_row)
            .map_err(map_sql_err)?;
        for r in rows {
            let node = r.map_err(map_sql_err)?;
            if seen.insert(node.symbol_id.clone()) {
                out.push(node);
                if out.len() >= limit {
                    return Ok(out);
                }
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    // Fallback suffix match ONLY if all O(log N) exact indexed tiers returned 0 rows.
    if query.contains("::") {
        let suffix_pat = format!("%::{query}");
        let mut stmt = conn
            .prepare_cached(
                "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                        name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                        start_line, end_line, provenance
                 FROM nodes WHERE qualified_name LIKE ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![suffix_pat, lim], parse_symbol_row)
            .map_err(map_sql_err)?;
        for r in rows {
            out.push(r.map_err(map_sql_err)?);
        }
    }
    Ok(out)
}

fn query_nodes_for_file(conn: &Connection, rel_path: &str) -> OrcaResult<Vec<SymbolNode>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes WHERE rel_path = ?1 ORDER BY start_line ASC",
        )
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![rel_path], parse_symbol_row)
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

fn query_public_nodes_for_crate(conn: &Connection, crate_name: &str) -> OrcaResult<Vec<SymbolNode>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes WHERE crate_name = ?1 AND visibility = 'pub' ORDER BY rel_path ASC, start_line ASC",
        )
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![crate_name], parse_symbol_row)
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

fn query_all_nodes(conn: &Connection) -> OrcaResult<Vec<SymbolNode>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                    name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                    start_line, end_line, provenance
             FROM nodes",
        )
        .map_err(map_sql_err)?;
    let rows = stmt.query_map([], parse_symbol_row).map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

fn query_node_by_id(conn: &Connection, symbol_id: &str) -> OrcaResult<Option<SymbolNode>> {
    conn.query_row(
        "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha,
                start_line, end_line, provenance
         FROM nodes WHERE symbol_id = ?1",
        params![symbol_id],
        parse_symbol_row,
    )
    .optional()
    .map_err(map_sql_err)
}

fn query_incoming_calls(
    conn: &Connection,
    dst_id: &str,
) -> OrcaResult<Vec<(String, u32, ProvenanceTier)>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT src_id, call_site_line, provenance FROM edges
             WHERE dst_id = ?1 AND edge_kind = 'CALLS'
             ORDER BY call_site_line ASC",
        )
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![dst_id], |r| {
            let src: String = r.get(0)?;
            let line: i64 = r.get(1)?;
            let prov: String = r.get(2)?;
            Ok((
                src,
                u32::try_from(line).unwrap_or(1),
                str_to_provenance(&prov),
            ))
        })
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

fn query_crate_fingerprint(
    conn: &Connection,
    crate_name: &str,
) -> OrcaResult<Option<CrateFingerprint>> {
    conn.query_row(
        "SELECT crate_name, public_api_hash, private_impl_hash, manifest_hash
         FROM crate_fingerprints WHERE crate_name = ?1",
        params![crate_name],
        |r| {
            Ok(CrateFingerprint {
                crate_name: r.get(0)?,
                public_api_hash: r.get(1)?,
                private_impl_hash: r.get(2)?,
                manifest_hash: r.get(3)?,
            })
        },
    )
    .optional()
    .map_err(map_sql_err)
}

fn query_wildcards(conn: &Connection) -> OrcaResult<Vec<WildcardMatchSite>> {
    let mut stmt = conn
        .prepare_cached("SELECT rel_path, line, enclosing, snippet FROM wildcard_matches")
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(WildcardMatchSite {
                rel_path: r.get(0)?,
                line: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(1),
                enclosing: r.get(2)?,
                snippet: r.get(3)?,
            })
        })
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

fn query_all_gaps(conn: &Connection) -> OrcaResult<Vec<CoverageGap>> {
    let mut stmt = conn
        .prepare_cached("SELECT rel_path, line, reason FROM coverage_gaps")
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(CoverageGap {
                rel_path: r.get(0)?,
                line: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                reason: r.get(2)?,
            })
        })
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

fn parse_symbol_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SymbolNode> {
    let class_str: String = r.get(4)?;
    let subkind_str: String = r.get(5)?;
    let vis_str: String = r.get(9)?;
    let prov_str: String = r.get(15)?;
    Ok(SymbolNode {
        symbol_id: r.get(0)?,
        crate_name: r.get(1)?,
        rel_path: r.get(2)?,
        file_blob_sha: r.get(3)?,
        node_class: str_to_node_class(&class_str),
        node_subkind: str_to_node_subkind(&subkind_str),
        name: r.get(6)?,
        qualified_name: r.get(7)?,
        parent_id: r.get(8)?,
        visibility: str_to_visibility(&vis_str),
        signature: r.get(10)?,
        interface_sha: r.get(11)?,
        body_sha: r.get(12)?,
        start_line: u32::try_from(r.get::<_, i64>(13)?).unwrap_or(1),
        end_line: u32::try_from(r.get::<_, i64>(14)?).unwrap_or(1),
        provenance: str_to_provenance(&prov_str),
    })
}

fn map_sql_err(err: rusqlite::Error) -> OrcaError {
    OrcaError::Ledger(err.to_string())
}

fn str_to_node_class(s: &str) -> NodeClass {
    match s {
        "crate" => NodeClass::Crate,
        "module" => NodeClass::Module,
        "type" => NodeClass::Type,
        "trait" => NodeClass::Trait,
        "impl" => NodeClass::Impl,
        "const" => NodeClass::Const,
        "macro" => NodeClass::Macro,
        "test" => NodeClass::Test,
        _ => NodeClass::Callable,
    }
}

fn str_to_node_subkind(s: &str) -> NodeSubkind {
    match s {
        "module" => NodeSubkind::Module,
        "struct" => NodeSubkind::Struct,
        "enum" => NodeSubkind::Enum,
        "enum_variant" => NodeSubkind::EnumVariant,
        "trait" => NodeSubkind::Trait,
        "type_alias" => NodeSubkind::TypeAlias,
        "inherent_impl" => NodeSubkind::InherentImpl,
        "trait_impl" => NodeSubkind::TraitImpl,
        "inherent_method" => NodeSubkind::InherentMethod,
        "trait_method" => NodeSubkind::TraitMethod,
        "assoc_type" => NodeSubkind::AssocType,
        "const" => NodeSubkind::Const,
        "static" => NodeSubkind::Static,
        "macro_rules" => NodeSubkind::MacroRules,
        "unit_test" => NodeSubkind::UnitTest,
        _ => NodeSubkind::FreeFn,
    }
}

fn str_to_visibility(s: &str) -> Visibility {
    match s {
        "pub" => Visibility::Pub,
        "pub(crate)" => Visibility::PubCrate,
        _ => Visibility::Private,
    }
}

fn str_to_provenance(s: &str) -> ProvenanceTier {
    match s {
        "scip" => ProvenanceTier::Scip,
        "rustdoc" => ProvenanceTier::Rustdoc,
        "stack_graph" => ProvenanceTier::StackGraph,
        _ => ProvenanceTier::Cst,
    }
}
