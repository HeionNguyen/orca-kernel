pub mod dag;
pub mod policy_facts;
pub mod rust_cst;
pub mod slicer;
pub mod stack_resolver;
pub mod stacked_store;
pub mod tier1;

use orca_types::CrateFingerprint;

pub use dag::WorkspaceDag;
pub use policy_facts::{compute_workspace_members_sha256, extract_rust_workspace_facts};
pub use rust_cst::{ParsedFileFacts, RawCallRef, RawUseBinding, parse_rust_file};
pub use slicer::compute_thin_slice;
pub use stack_resolver::StackGraphResolver;
pub use stacked_store::{
    IndexStats, OverlayUpdateStats, StackedFactStore, read_inline_snippet, read_line_range,
};
pub use tier1::{Tier1Capabilities, inspect_rustdoc_json, probe_tier1_capabilities};

/// Salsa Early-Cutoff predicate: downstream crates MUST only be invalidated when
/// `public_api_hash` or `manifest_hash` changes — private body edits trigger early cutoff.
pub fn requires_downstream_invalidation(
    prev: &CrateFingerprint,
    next: &CrateFingerprint,
) -> bool {
    prev.public_api_hash != next.public_api_hash || prev.manifest_hash != next.manifest_hash
}

#[cfg(test)]
mod tests {
    use orca_types::{CrateFingerprint, NodeClass, NodeSubkind, OrcaResult};

    use super::*;

    #[test]
    fn workspace_dag_topological_waves_and_cycle_rejection() -> OrcaResult<()> {
        let snap = WorkspaceDag::from_raw_nodes(
            "/repo",
            vec![
                ("types".into(), "crates/types/Cargo.toml".into(), "crates/types".into(), vec![]),
                (
                    "substrate".into(),
                    "crates/substrate/Cargo.toml".into(),
                    "crates/substrate".into(),
                    vec!["types".into()],
                ),
                (
                    "intel".into(),
                    "crates/intel/Cargo.toml".into(),
                    "crates/intel".into(),
                    vec!["types".into()],
                ),
                (
                    "kernel".into(),
                    "crates/kernel/Cargo.toml".into(),
                    "crates/kernel".into(),
                    vec!["substrate".into(), "intel".into()],
                ),
            ],
        )?;
        assert_eq!(snap.waves.len(), 3);
        assert_eq!(snap.waves[0], vec!["types"]);
        assert_eq!(snap.waves[1], vec!["intel", "substrate"]);
        assert_eq!(snap.waves[2], vec!["kernel"]);

        let cyclic = WorkspaceDag::from_raw_nodes(
            "/repo",
            vec![
                ("a".into(), "a/Cargo.toml".into(), "a".into(), vec!["b".into()]),
                ("b".into(), "b/Cargo.toml".into(), "b".into(), vec!["a".into()]),
            ],
        );
        assert!(cyclic.is_err());
        Ok(())
    }

    #[test]
    fn salsa_early_cutoff_ignores_private_body_only_changes() {
        let prev = CrateFingerprint {
            crate_name: "orca-types".into(),
            public_api_hash: "pub-v1".into(),
            private_impl_hash: "priv-v1".into(),
            manifest_hash: "man-v1".into(),
        };
        let same_pub = CrateFingerprint {
            private_impl_hash: "priv-v2".into(),
            ..prev.clone()
        };
        let changed_pub = CrateFingerprint {
            public_api_hash: "pub-v2".into(),
            ..prev.clone()
        };
        assert!(!requires_downstream_invalidation(&prev, &same_pub));
        assert!(requires_downstream_invalidation(&prev, &changed_pub));
    }

    #[test]
    fn cst_parser_extracts_all_methods_in_large_impl_blocks() {
        // Construct a synthetic impl block > 260 lines with 20 methods to verify 100% extraction.
        let mut src = String::from("pub struct BigEngine;\nimpl BigEngine {\n");
        for i in 0..20 {
            src.push_str(&format!(
                "    pub fn method_{i}(&self, x: u32) -> u32 {{\n        let a = x + {i};\n        let b = a * 2;\n        // padding\n        // padding\n        // padding\n        // padding\n        // padding\n        // padding\n        // padding\n        // padding\n        // padding\n        b\n    }}\n"
            ));
        }
        src.push_str("}\n");
        assert!(src.lines().count() > 260);

        let parsed = parse_rust_file("demo", "crates/demo/src/lib.rs", &src);
        let methods: Vec<_> = parsed
            .nodes
            .iter()
            .filter(|n| n.node_subkind == NodeSubkind::InherentMethod)
            .collect();
        assert_eq!(methods.len(), 20);
        assert!(methods.iter().all(|m| m.parent_id.is_some()));
        assert!(methods.iter().all(|m| m.node_class == NodeClass::Callable));
    }
}
