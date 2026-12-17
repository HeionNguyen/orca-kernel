use std::collections::BTreeMap;

use orca_types::{CanonicalSymbol, CrateFingerprint, DiffSketch, OrcaResult};

/// Trait boundary for Block 3 (`S-Glean`) Incremental Semantic Fact Store.
///
/// In M0 this establishes the stable trait contract and Salsa Early-Cutoff semantics;
/// M1 plugs in `tree-sitter` + `rust-analyzer` LSIF/SCIP incremental indexing behind this trait.
pub trait FactStore: Send + Sync {
    fn upsert_symbol(&mut self, symbol: CanonicalSymbol) -> OrcaResult<()>;
    fn get_symbol(&self, symbol_id: &str) -> OrcaResult<Option<CanonicalSymbol>>;
    fn search_symbols(&self, query: &str, limit: usize) -> OrcaResult<Vec<CanonicalSymbol>>;
    fn set_crate_fingerprint(&mut self, fingerprint: CrateFingerprint) -> OrcaResult<()>;
    fn get_crate_fingerprint(&self, crate_name: &str) -> OrcaResult<Option<CrateFingerprint>>;
}

/// Salsa Early-Cutoff predicate: returns `true` iff downstream dependent crates MUST be invalidated.
///
/// Private implementation edits (`private_impl_hash` only) trigger early cutoff (`false`).
pub fn requires_downstream_invalidation(
    previous: &CrateFingerprint,
    current: &CrateFingerprint,
) -> bool {
    previous.public_api_hash != current.public_api_hash
        || previous.manifest_hash != current.manifest_hash
}

/// Builds a token-budgeted `DiffSketch` summarizing touched files & changed public symbols.
pub fn build_diff_sketch(
    crate_name: &str,
    files_touched: Vec<String>,
    public_symbols_changed: Vec<String>,
    lines_added: u32,
    lines_removed: u32,
    candidate_tree_hash: String,
) -> DiffSketch {
    DiffSketch {
        crate_name: crate_name.to_string(),
        files_touched,
        public_symbols_changed,
        lines_added,
        lines_removed,
        candidate_tree_hash,
    }
}

/// Deterministic in-memory `FactStore` implementation for M0 testing and lightweight sessions.
#[derive(Debug, Default)]
pub struct InMemoryFactStore {
    symbols: BTreeMap<String, CanonicalSymbol>,
    fingerprints: BTreeMap<String, CrateFingerprint>,
}

impl InMemoryFactStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl FactStore for InMemoryFactStore {
    fn upsert_symbol(&mut self, symbol: CanonicalSymbol) -> OrcaResult<()> {
        self.symbols.insert(symbol.symbol_id.clone(), symbol);
        Ok(())
    }

    fn get_symbol(&self, symbol_id: &str) -> OrcaResult<Option<CanonicalSymbol>> {
        Ok(self.symbols.get(symbol_id).cloned())
    }

    fn search_symbols(&self, query: &str, limit: usize) -> OrcaResult<Vec<CanonicalSymbol>> {
        let needle = query.to_ascii_lowercase();
        let mut results: Vec<CanonicalSymbol> = self
            .symbols
            .values()
            .filter(|sym| {
                needle.is_empty()
                    || sym.path.to_ascii_lowercase().contains(&needle)
                    || sym.signature.to_ascii_lowercase().contains(&needle)
                    || sym.crate_name.to_ascii_lowercase().contains(&needle)
            })
            .take(limit)
            .cloned()
            .collect();
        results.sort_by(|a, b| a.symbol_id.cmp(&b.symbol_id));
        Ok(results)
    }

    fn set_crate_fingerprint(&mut self, fingerprint: CrateFingerprint) -> OrcaResult<()> {
        self.fingerprints
            .insert(fingerprint.crate_name.clone(), fingerprint);
        Ok(())
    }

    fn get_crate_fingerprint(&self, crate_name: &str) -> OrcaResult<Option<CrateFingerprint>> {
        Ok(self.fingerprints.get(crate_name).cloned())
    }
}
