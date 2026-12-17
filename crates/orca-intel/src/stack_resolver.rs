use std::collections::{BTreeMap, BTreeSet};

use orca_types::{EdgeKind, NodeClass, ProvenanceTier, SymbolEdge, SymbolNode};

use crate::rust_cst::{ParsedFileFacts, RawCallRef, RawUseBinding};

/// File-Incremental Stack-Graph-inspired Cross-File Symbol & Call Resolver (`S-Glean` Tier 0).
///
/// Pre-indexes workspace symbols ONCE (`O(N)`) and resolves `pub use` re-exports and
/// `CallExpr`/`MethodCallExpr` targets across files in `O(|calls|)` without invoking `rustc`.
pub struct StackGraphResolver<'a> {
    by_short_name: BTreeMap<&'a str, Vec<&'a SymbolNode>>,
    by_qualified: BTreeMap<&'a str, &'a SymbolNode>,
}

impl<'a> StackGraphResolver<'a> {
    /// Builds the lookup index ONCE across `all_nodes`.
    pub fn new(all_nodes: &'a [SymbolNode]) -> Self {
        let mut by_short_name: BTreeMap<&'a str, Vec<&'a SymbolNode>> = BTreeMap::new();
        let mut by_qualified: BTreeMap<&'a str, &'a SymbolNode> = BTreeMap::new();

        for node in all_nodes {
            by_qualified.insert(node.qualified_name.as_str(), node);
            if matches!(
                node.node_class,
                NodeClass::Callable | NodeClass::Type | NodeClass::Trait | NodeClass::Macro
            ) {
                by_short_name
                    .entry(node.name.as_str())
                    .or_default()
                    .push(node);
            }
        }
        Self {
            by_short_name,
            by_qualified,
        }
    }

    /// Convenience single-file helper.
    pub fn resolve_file_edges(
        file_facts: &ParsedFileFacts,
        all_nodes: &'a [SymbolNode],
    ) -> Vec<SymbolEdge> {
        let resolver = Self::new(all_nodes);
        resolver.resolve_file(file_facts)
    }

    /// Resolves cross-file `Calls` and `Reexports` edges for a single `ParsedFileFacts`.
    pub fn resolve_file(&self, file_facts: &ParsedFileFacts) -> Vec<SymbolEdge> {
        let mut import_map: BTreeMap<&str, &str> = BTreeMap::new();
        let mut edges = Vec::new();
        let mut dedup: BTreeSet<(String, String, u32)> = BTreeSet::new();

        for binding in &file_facts.use_bindings {
            import_map.insert(binding.local_name.as_str(), binding.target_path.as_str());
            if binding.is_reexport {
                self.resolve_reexport_edge(file_facts, binding, &mut edges);
            }
        }

        for raw_call in &file_facts.raw_calls {
            if let Some(target_node) = self.resolve_single_call(file_facts, raw_call, &import_map) {
                if target_node.symbol_id == raw_call.caller_symbol_id {
                    continue;
                }
                let key = (
                    raw_call.caller_symbol_id.clone(),
                    target_node.symbol_id.clone(),
                    raw_call.line,
                );
                if dedup.insert(key) {
                    let prov = if target_node.rel_path == file_facts.rel_path {
                        ProvenanceTier::Cst
                    } else {
                        ProvenanceTier::StackGraph
                    };
                    edges.push(SymbolEdge {
                        src_id: raw_call.caller_symbol_id.clone(),
                        dst_id: target_node.symbol_id.clone(),
                        edge_kind: EdgeKind::Calls,
                        call_site_line: raw_call.line,
                        provenance: prov,
                    });
                }
            }
        }

        edges
    }

    fn resolve_reexport_edge(
        &self,
        file_facts: &ParsedFileFacts,
        binding: &RawUseBinding,
        out: &mut Vec<SymbolEdge>,
    ) {
        let target_suffix = binding
            .target_path
            .trim_start_matches("crate::")
            .trim_start_matches("self::")
            .trim_start_matches("super::");

        let target_node = self
            .by_qualified
            .get(binding.target_path.as_str())
            .copied()
            .or_else(|| {
                let short = binding.target_path.rsplit("::").next()?;
                let cands = self.by_short_name.get(short)?;
                cands
                    .iter()
                    .find(|n| n.qualified_name.ends_with(target_suffix))
                    .or_else(|| cands.iter().find(|n| n.crate_name == file_facts.crate_name))
                    .copied()
            });

        if let Some(target) = target_node {
            out.push(SymbolEdge {
                src_id: format!("reexport:{}:{}", file_facts.crate_name, binding.local_name),
                dst_id: target.symbol_id.clone(),
                edge_kind: EdgeKind::Reexports,
                call_site_line: binding.line,
                provenance: ProvenanceTier::StackGraph,
            });
        }
    }

    fn resolve_single_call(
        &self,
        file_facts: &ParsedFileFacts,
        raw_call: &RawCallRef,
        import_map: &BTreeMap<&str, &str>,
    ) -> Option<&'a SymbolNode> {
        let candidates = self.by_short_name.get(raw_call.callee_name.as_str())?;
        let callable_cands: Vec<&SymbolNode> = candidates
            .iter()
            .copied()
            .filter(|n| n.node_class == NodeClass::Callable)
            .collect();
        if callable_cands.is_empty() {
            return None;
        }

        // 1. Exact qualified receiver hint (`Type::method` or `module::func`).
        if let Some(hint) = &raw_call.receiver_hint {
            let normalized_hint = hint
                .trim_start_matches("crate::")
                .trim_start_matches("Self::")
                .trim_start_matches("self::");
            if let Some(exact) = self.by_qualified.get(normalized_hint).copied() {
                return Some(exact);
            }
            let suffix = format!("::{normalized_hint}");
            if let Some(hit) = callable_cands
                .iter()
                .find(|n| n.qualified_name.ends_with(&suffix) || n.qualified_name == normalized_hint)
            {
                return Some(hit);
            }
            if hint.starts_with("Self::")
                && let Some(hit) = callable_cands
                    .iter()
                    .find(|n| n.rel_path == file_facts.rel_path)
            {
                return Some(hit);
            }
        }

        // 2. Imported symbol via `use` stack binding.
        if let Some(imported_path) = import_map.get(raw_call.callee_name.as_str()) {
            let suffix = imported_path
                .trim_start_matches("crate::")
                .trim_start_matches("super::")
                .trim_start_matches("self::");
            if let Some(hit) = callable_cands
                .iter()
                .find(|n| n.qualified_name.ends_with(suffix))
            {
                return Some(hit);
            }
        }

        // 3. Same file exact match.
        if let Some(same_file) = callable_cands
            .iter()
            .find(|n| n.rel_path == file_facts.rel_path)
        {
            return Some(same_file);
        }

        // 4. Same crate unique match.
        let same_crate: Vec<&SymbolNode> = callable_cands
            .iter()
            .copied()
            .filter(|n| n.crate_name == file_facts.crate_name)
            .collect();
        if same_crate.len() == 1 {
            return Some(same_crate[0]);
        }

        // 5. Global unique callable match across workspace.
        if callable_cands.len() == 1 {
            return Some(callable_cands[0]);
        }

        // 6. Prefer unique public callable if cross-crate.
        let pub_cands: Vec<&SymbolNode> = callable_cands
            .iter()
            .copied()
            .filter(|n| n.visibility == orca_types::Visibility::Pub)
            .collect();
        if pub_cands.len() == 1 {
            return Some(pub_cands[0]);
        }

        None
    }
}
