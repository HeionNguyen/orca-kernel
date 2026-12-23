use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Instant;

use orca_types::{
    CoverageGap, CrateFingerprint, NodeSubkind, OrcaError, OrcaResult, SymbolEdge, SymbolNode,
    Visibility, WildcardMatchSite, sha256_parts, sha256_str,
};
use rusqlite::{TransactionBehavior, params};

use crate::dag::WorkspaceDag;
use crate::rust_cst::{ParsedFileFacts, parse_rust_file};
use crate::stack_resolver::StackGraphResolver;
use crate::tier1::probe_tier1_capabilities;

use super::sql::{insert_aux_facts_tx, insert_edges_tx, insert_nodes_tx, map_sql_err};
use super::{IndexStats, OverlayUpdateStats, StackedFactStore};

impl StackedFactStore {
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
            let mut rs_rel_paths = BTreeSet::new();
            orca_types::collect_rs_files(&self.repo_root, &crate_root_abs, &mut rs_rel_paths)?;
            for rel_path in rs_rel_paths {
                let abs_path = self.repo_root.join(&rel_path);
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

        let mut conn = self.lock_base()?;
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
        insert_aux_facts_tx(&tx, &fingerprints, &all_wildcards, &all_gaps)?;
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
        if self.overlay_conn.is_none() {
            return Err(OrcaError::Validation(
                "StackedFactStore has no attached overlay DB".to_string(),
            ));
        }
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

        let mut ovl_conn = self.lock_overlay()?.ok_or_else(|| {
            OrcaError::Validation("StackedFactStore has no attached overlay DB".to_string())
        })?;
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
        insert_aux_facts_tx(&tx, &updated_fps, &ovl_wildcards, &ovl_gaps)?;
        tx.commit().map_err(map_sql_err)?;

        Ok(OverlayUpdateStats {
            files_reindexed: reindexed.len(),
            files_deleted: deleted_paths.len(),
            overlay_nodes: ovl_nodes.len(),
            overlay_edges: ovl_edges.len(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }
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
