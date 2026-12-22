use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use orca_types::{OrcaError, OrcaResult, WorkspaceCrateNode, WorkspaceDagSnapshot};
use serde::Deserialize;

/// Cargo workspace dependency DAG loader & Kahn topological wave scheduler (`S-Glean` M0 foundation).
pub struct WorkspaceDag;

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    workspace_root: String,
    workspace_members: Vec<String>,
    packages: Vec<CargoPackage>,
}

#[derive(Debug, Deserialize)]
struct CargoPackage {
    id: String,
    name: String,
    manifest_path: String,
    #[serde(default)]
    dependencies: Vec<CargoDep>,
    #[serde(default)]
    targets: Vec<CargoTarget>,
}

#[derive(Debug, Deserialize)]
struct CargoDep {
    name: String,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CargoTarget {
    #[serde(default)]
    kind: Vec<String>,
}

/// Detailed crate metadata passed into `WorkspaceDag::from_raw_nodes_detailed`.
#[derive(Debug, Clone)]
pub struct RawCrateNode {
    pub name: String,
    pub manifest_rel: String,
    pub root_rel: String,
    pub internal_deps: Vec<String>,
    pub external_deps: Vec<String>,
    pub has_bin_target: bool,
    pub has_lib_target: bool,
}

impl WorkspaceDag {
    /// Loads a real Cargo workspace DAG via `cargo metadata --no-deps --format-version 1`.
    pub fn load_from_cargo_metadata(repo_dir: &Path) -> OrcaResult<WorkspaceDagSnapshot> {
        let output = Command::new("cargo")
            .args(["metadata", "--no-deps", "--format-version", "1"])
            .current_dir(repo_dir)
            .output()
            .map_err(|e| OrcaError::Io(format!("failed to invoke cargo metadata: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(OrcaError::ContractError(format!(
                "cargo metadata failed: {stderr}"
            )));
        }

        let meta: CargoMetadata = serde_json::from_slice(&output.stdout)?;
        let member_ids: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
        let ws_root = Path::new(&meta.workspace_root);

        let member_packages: Vec<&CargoPackage> = meta
            .packages
            .iter()
            .filter(|p| member_ids.contains(p.id.as_str()))
            .collect();
        let member_names: BTreeSet<&str> = member_packages.iter().map(|p| p.name.as_str()).collect();

        let mut raw_nodes: Vec<RawCrateNode> = Vec::new();
        for pkg in member_packages {
            let manifest_path = Path::new(&pkg.manifest_path);
            let manifest_rel = manifest_path
                .strip_prefix(ws_root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| pkg.manifest_path.clone());
            let root_rel = manifest_path
                .parent()
                .and_then(|p| p.strip_prefix(ws_root).ok())
                .map(|p| {
                    let s = p.to_string_lossy().replace('\\', "/");
                    if s.is_empty() { ".".to_string() } else { s }
                })
                .unwrap_or_else(|| ".".to_string());

            let mut internal_deps = BTreeSet::new();
            let mut external_deps = BTreeSet::new();
            for dep in &pkg.dependencies {
                // Exclude dev-dependencies from the strict acyclic compile DAG.
                if dep.kind.as_deref() == Some("dev") {
                    continue;
                }
                if member_names.contains(dep.name.as_str()) {
                    if dep.name != pkg.name {
                        internal_deps.insert(dep.name.clone());
                    }
                } else {
                    external_deps.insert(dep.name.clone());
                }
            }

            let has_bin_target = pkg
                .targets
                .iter()
                .any(|t| t.kind.iter().any(|k| k == "bin"));
            let has_lib_target = pkg.targets.iter().any(|t| {
                t.kind
                    .iter()
                    .any(|k| matches!(k.as_str(), "lib" | "rlib" | "cdylib" | "dylib" | "staticlib" | "proc-macro"))
            });

            raw_nodes.push(RawCrateNode {
                name: pkg.name.clone(),
                manifest_rel,
                root_rel,
                internal_deps: internal_deps.into_iter().collect(),
                external_deps: external_deps.into_iter().collect(),
                has_bin_target,
                has_lib_target,
            });
        }

        Self::from_raw_nodes_detailed(&meta.workspace_root, raw_nodes)
    }

    /// Builds a topologically layered `WorkspaceDagSnapshot` from `(name, manifest_rel, root_rel, internal_deps)`.
    ///
    /// Returns `Err(OrcaError::ContractError)` if the crate dependency graph contains any cycle.
    pub fn from_raw_nodes(
        workspace_root: &str,
        raw_nodes: Vec<(String, String, String, Vec<String>)>,
    ) -> OrcaResult<WorkspaceDagSnapshot> {
        let detailed = raw_nodes
            .into_iter()
            .map(|(name, manifest_rel, root_rel, internal_deps)| RawCrateNode {
                name,
                manifest_rel,
                root_rel,
                internal_deps,
                external_deps: Vec::new(),
                has_bin_target: false,
                has_lib_target: true,
            })
            .collect();
        Self::from_raw_nodes_detailed(workspace_root, detailed)
    }

    /// Builds a topologically layered `WorkspaceDagSnapshot` preserving external deps and bin/lib target kinds.
    pub fn from_raw_nodes_detailed(
        workspace_root: &str,
        raw_nodes: Vec<RawCrateNode>,
    ) -> OrcaResult<WorkspaceDagSnapshot> {
        let mut deps_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut rdeps_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut meta_map: BTreeMap<String, RawCrateNode> = BTreeMap::new();

        for node in raw_nodes {
            let dep_set: BTreeSet<String> = node.internal_deps.iter().cloned().collect();
            deps_map.insert(node.name.clone(), dep_set);
            rdeps_map.entry(node.name.clone()).or_default();
            meta_map.insert(node.name.clone(), node);
        }

        let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
        for (node, deps) in &deps_map {
            let mut count = 0usize;
            for dep in deps {
                if deps_map.contains_key(dep) {
                    count += 1;
                    rdeps_map.entry(dep.clone()).or_default().insert(node.clone());
                }
            }
            indegree.insert(node.clone(), count);
        }

        let mut waves: Vec<Vec<String>> = Vec::new();
        let mut tier_map: BTreeMap<String, u32> = BTreeMap::new();
        let mut remaining = indegree.len();
        let mut tier: u32 = 0;

        while remaining > 0 {
            let ready: Vec<String> = indegree
                .iter()
                .filter_map(|(k, &deg)| {
                    if deg == 0 && !tier_map.contains_key(k) {
                        Some(k.clone())
                    } else {
                        None
                    }
                })
                .collect();

            if ready.is_empty() {
                let cyclic: Vec<String> = indegree
                    .keys()
                    .filter(|k| !tier_map.contains_key(*k))
                    .cloned()
                    .collect();
                return Err(OrcaError::ContractError(format!(
                    "dependency cycle detected in workspace DAG involving crates: {:?}",
                    cyclic
                )));
            }

            for node in &ready {
                tier_map.insert(node.clone(), tier);
                remaining -= 1;
                if let Some(dependents) = rdeps_map.get(node) {
                    for dep_of in dependents {
                        if let Some(deg) = indegree.get_mut(dep_of) {
                            *deg = deg.saturating_sub(1);
                        }
                    }
                }
            }
            waves.push(ready);
            tier += 1;
        }

        let mut nodes = Vec::with_capacity(deps_map.len());
        for (name, deps) in deps_map {
            let raw = meta_map.remove(&name);
            let (manifest_rel, root_rel, external_deps, has_bin_target, has_lib_target) =
                match raw {
                    Some(r) => (
                        r.manifest_rel,
                        r.root_rel,
                        r.external_deps,
                        r.has_bin_target,
                        r.has_lib_target,
                    ),
                    None => (String::new(), String::new(), Vec::new(), false, false),
                };
            let topo_tier = tier_map.get(&name).copied().unwrap_or(0);
            nodes.push(WorkspaceCrateNode {
                name,
                manifest_rel,
                root_rel,
                internal_deps: deps.into_iter().collect(),
                external_deps,
                has_bin_target,
                has_lib_target,
                topo_tier,
            });
        }
        nodes.sort_by(|a, b| a.topo_tier.cmp(&b.topo_tier).then_with(|| a.name.cmp(&b.name)));

        Ok(WorkspaceDagSnapshot {
            workspace_root: workspace_root.to_string(),
            nodes,
            waves,
        })
    }
}
