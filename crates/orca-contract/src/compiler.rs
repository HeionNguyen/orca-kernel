use std::collections::BTreeSet;

use orca_types::{
    AssumeGuarantee, AssuranceTier, ContractIR, DEFAULT_HELD_OUT_PREFIX, FrameSpec, ObligationIR,
    OracleSpec, OrcaError, OrcaResult, StageContract, WorkspaceDagSnapshot,
};

use crate::validator::validate_contract_ir;

/// Automatically synthesizes a valid, frame-disjoint, DAG-ordered `ContractIR` for a selected
/// set of workspace crates from a `WorkspaceDagSnapshot`.
pub fn compile_contract_from_dag(
    contract_id: &str,
    base_commit: &str,
    dag: &WorkspaceDagSnapshot,
    target_crates: &[String],
    objective_prefix: &str,
) -> OrcaResult<ContractIR> {
    if target_crates.is_empty() {
        return Err(OrcaError::ContractError(
            "target_crates cannot be empty".to_string(),
        ));
    }
    let requested: BTreeSet<&str> = target_crates.iter().map(String::as_str).collect();
    let mut stages = Vec::new();

    for node in &dag.nodes {
        if !requested.contains(node.name.as_str()) {
            continue;
        }
        // Build read_footprint strictly from upstream crate roots (disjoint from same-wave peers!).
        let mut read_roots = Vec::new();
        for dep_name in &node.internal_deps {
            if let Some(dep_node) = dag.nodes.iter().find(|n| n.name == *dep_name) {
                read_roots.push(dep_node.root_rel.clone());
            }
        }
        if read_roots.is_empty() {
            read_roots.push(node.root_rel.clone());
        }

        let frame = FrameSpec::new(
            read_roots,
            vec![node.root_rel.clone()],
            vec!["Cargo.lock".to_string()],
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
        )?;

        let oracle_id = format!("orc-check-{}", node.name);
        let stage = StageContract {
            stage_id: format!("stage.{}", node.name),
            wave_index: node.topo_tier,
            crate_name: node.name.clone(),
            objective: format!("{objective_prefix}: {}", node.name),
            frame,
            assume_guarantee: AssumeGuarantee {
                assumes: node
                    .internal_deps
                    .iter()
                    .map(|d| format!("upstream crate `{d}` public interface satisfied"))
                    .collect(),
                guarantees: vec![
                    format!("crate `{}` passes cargo check & unit tests", node.name),
                    "zero out-of-frame file mutations".to_string(),
                ],
            },
            obligations: vec![ObligationIR {
                obligation_id: format!("OBL-{}", node.name.to_uppercase().replace('-', "_")),
                description: format!("Verify `{}` compiles cleanly without warnings", node.name),
                oracle_id: oracle_id.clone(),
                required: true,
            }],
            oracles: vec![OracleSpec {
                oracle_id,
                command: vec![
                    "cargo".to_string(),
                    "check".to_string(),
                    "-p".to_string(),
                    node.name.clone(),
                ],
                timeout_secs: 120,
                is_held_out: false,
            }],
            tier: AssuranceTier::Tier2Standard,
        };
        stages.push(stage);
    }

    let contract = ContractIR::new(contract_id.to_string(), 1, base_commit.to_string(), stages)?;
    let _ = validate_contract_ir(&contract, Some(dag))?;
    Ok(contract)
}
