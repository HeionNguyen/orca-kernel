use std::collections::{BTreeMap, BTreeSet};

use orca_types::{
    ApiChangeKind, DirectedImpactEntry, NodeSubkind, OrcaError, OrcaResult, ProvenanceTier,
    PublicApiChange, SemanticDiffSketch, SymbolNode, Visibility,
};

use crate::requires_downstream_invalidation;

use super::StackedFactStore;
use super::sql::{map_sql_err, query_all_gaps, query_all_nodes, query_nodes_for_file};

impl StackedFactStore {
    /// Computes a Glean-style `SemanticDiffSketch` comparing `base.facts.db` against `overlay.<slot>.db`.
    ///
    /// Automatically classifies `early_cutoff_crates` (where `public_api_hash` is unchanged!) vs
    /// `invalidated_crates`, lists `PublicApiChange`s, and computes `DirectedImpactEntry` callers.
    pub fn compute_semantic_diff_sketch(
        &self,
        base_sha: &str,
        head_sha: &str,
    ) -> OrcaResult<SemanticDiffSketch> {
        let (touched_files, touched_crates, ovl_nodes, ovl_gaps) = {
            let ovl = self.lock_overlay()?.ok_or_else(|| {
                OrcaError::Validation(
                    "cannot compute SemanticDiffSketch without an overlay DB".to_string(),
                )
            })?;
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
            let base = self.lock_base()?;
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
}
