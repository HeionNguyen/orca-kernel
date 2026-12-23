use std::collections::{BTreeMap, BTreeSet};

use orca_types::{
    CrateFingerprint, InlineHit, NodeClass, NodeSubkind, OrcaResult, ProvenanceTier, SymbolNode,
    WildcardMatchSite,
};
use rusqlite::params;

use super::StackedFactStore;
use super::snippets::read_inline_snippet;
use super::sql::{
    map_sql_err, query_all_nodes, query_crate_fingerprint, query_incoming_calls, query_node_by_id,
    query_nodes_by_str, query_nodes_for_file, query_public_nodes_for_crate, query_wildcards,
};

impl StackedFactStore {
    /// Sub-millisecond symbol lookup against `Overlay |> Base` by `symbol_id`, `qualified_name`,
    /// `Type::method` suffix, or short `name`.
    pub fn lookup_symbol(&self, query: &str, limit: usize) -> OrcaResult<Vec<SymbolNode>> {
        let masked = self.masked_overlay_files()?;
        let mut results = Vec::new();
        let mut seen = BTreeSet::new();

        if let Some(ovl) = self.lock_overlay()? {
            for n in query_nodes_by_str(&ovl, query, limit)? {
                if seen.insert(n.symbol_id.clone()) {
                    results.push(n);
                }
            }
        }

        if results.len() < limit {
            let base = self.lock_base()?;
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
            if let Some(ovl) = self.lock_overlay()? {
                return query_nodes_for_file(&ovl, &norm);
            }
            return Ok(Vec::new());
        }
        let base = self.lock_base()?;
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
    pub fn list_large_impl_methods(
        &self,
        min_lines: u32,
    ) -> OrcaResult<Vec<(SymbolNode, Vec<SymbolNode>)>> {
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
    pub fn public_interface_mli(
        &self,
        crate_name: &str,
        max_lines: usize,
    ) -> OrcaResult<Vec<String>> {
        let masked = self.masked_overlay_files()?;
        let mut nodes = Vec::new();
        if let Some(ovl) = self.lock_overlay()? {
            nodes.extend(query_public_nodes_for_crate(&ovl, crate_name)?);
        }
        {
            let base = self.lock_base()?;
            for n in query_public_nodes_for_crate(&base, crate_name)? {
                if !masked.contains(&n.rel_path) {
                    nodes.push(n);
                }
            }
        }
        nodes.sort_by(|a, b| {
            a.rel_path
                .cmp(&b.rel_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
        });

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

        if let Some(ovl) = self.lock_overlay()? {
            for tid in &target_ids {
                for (src_id, line, prov) in query_incoming_calls(&ovl, tid)? {
                    if seen.insert((src_id.clone(), line)) {
                        raw_hits.push((src_id, line, prov));
                    }
                }
            }
        }
        {
            let base = self.lock_base()?;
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
        if let Some(ovl) = self.lock_overlay()?
            && let Some(fp) = query_crate_fingerprint(&ovl, crate_name)?
        {
            return Ok(Some(fp));
        }
        self.get_base_crate_fingerprint(crate_name)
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
        let conn = self.lock_base()?;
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
            .query_map(
                params![pattern, i64::try_from(limit.max(1)).unwrap_or(10)],
                |r| r.get::<_, String>(0),
            )
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sql_err)?);
        }
        Ok(out)
    }

    pub(super) fn get_base_crate_fingerprint(
        &self,
        crate_name: &str,
    ) -> OrcaResult<Option<CrateFingerprint>> {
        let base = self.lock_base()?;
        query_crate_fingerprint(&base, crate_name)
    }

    pub(super) fn masked_overlay_files(&self) -> OrcaResult<BTreeSet<String>> {
        let Some(ovl) = self.lock_overlay()? else {
            return Ok(BTreeSet::new());
        };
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

    pub(super) fn load_base_file_crates(&self) -> OrcaResult<BTreeMap<String, String>> {
        let base = self.lock_base()?;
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

    pub(super) fn load_all_merged_nodes(&self) -> OrcaResult<Vec<SymbolNode>> {
        let masked = self.masked_overlay_files()?;
        let mut nodes = Vec::new();
        if let Some(ovl) = self.lock_overlay()? {
            nodes.extend(query_all_nodes(&ovl)?);
        }
        {
            let base = self.lock_base()?;
            for n in query_all_nodes(&base)? {
                if !masked.contains(&n.rel_path) {
                    nodes.push(n);
                }
            }
        }
        Ok(nodes)
    }

    pub(super) fn load_all_wildcard_matches(&self) -> OrcaResult<Vec<WildcardMatchSite>> {
        let masked = self.masked_overlay_files()?;
        let mut out = Vec::new();
        if let Some(ovl) = self.lock_overlay()? {
            out.extend(query_wildcards(&ovl)?);
        }
        {
            let base = self.lock_base()?;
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
        if let Some(ovl) = self.lock_overlay()?
            && let Some(n) = query_node_by_id(&ovl, symbol_id)?
        {
            return Ok(Some(n));
        }
        let base = self.lock_base()?;
        if let Some(n) = query_node_by_id(&base, symbol_id)?
            && !masked.contains(&n.rel_path)
        {
            return Ok(Some(n));
        }
        Ok(None)
    }
}
