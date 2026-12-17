use std::collections::BTreeMap;

use orca_types::{
    ContractIR, OrcaError, OrcaResult, StageContract, WorkspaceDagSnapshot, paths_overlap,
};
use serde::{Deserialize, Serialize};

/// Structured summary returned when a `ContractIR` passes static Separation-Logic & DAG validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractValidationReport {
    pub contract_id: String,
    pub contract_hash: String,
    pub wave_count: usize,
    pub stage_count: usize,
    pub dag_checked: bool,
}

/// Separation Logic Frame Rule validator (`PC-AGC` Block 4).
///
/// For every parallel wave `w`, enforces:
/// 1. `∀ i ≠ j ∈ w: W_i ∩ W_j = ∅` (pairwise write-footprint disjointness).
/// 2. `∀ i ≠ j ∈ w: W_i ∩ R_j = ∅` (zero concurrent read-write hazard inside the same wave).
/// 3. `∀ i: W_i ∩ X_i = ∅` and `(W_i ∪ R_i) ∩ P_held = ∅` (frame & held-out oracle isolation).
pub fn verify_wave_frame_disjointness(stages: &[StageContract]) -> OrcaResult<()> {
    let mut by_wave: BTreeMap<u32, Vec<&StageContract>> = BTreeMap::new();
    for stage in stages {
        // Re-check single-stage internal invariants defensively.
        for w in &stage.frame.write_footprint {
            for x in &stage.frame.forbidden_footprint {
                if paths_overlap(w, x) {
                    return Err(OrcaError::FrameViolation(format!(
                        "stage '{}' write_footprint '{w}' overlaps forbidden_footprint '{x}'",
                        stage.stage_id
                    )));
                }
            }
            for h in &stage.frame.held_out_oracle_prefixes {
                if paths_overlap(w, h) {
                    return Err(OrcaError::FrameViolation(format!(
                        "stage '{}' write_footprint '{w}' overlaps held-out prefix '{h}'",
                        stage.stage_id
                    )));
                }
            }
        }
        for r in &stage.frame.read_footprint {
            for h in &stage.frame.held_out_oracle_prefixes {
                if paths_overlap(r, h) {
                    return Err(OrcaError::FrameViolation(format!(
                        "stage '{}' read_footprint '{r}' overlaps held-out prefix '{h}'",
                        stage.stage_id
                    )));
                }
            }
        }
        by_wave.entry(stage.wave_index).or_default().push(stage);
    }

    for (wave_idx, wave_stages) in &by_wave {
        for i in 0..wave_stages.len() {
            for j in (i + 1)..wave_stages.len() {
                let a = wave_stages[i];
                let b = wave_stages[j];

                // Check W_a ∩ W_b = ∅
                for wa in &a.frame.write_footprint {
                    for wb in &b.frame.write_footprint {
                        if paths_overlap(wa, wb) {
                            return Err(OrcaError::FrameViolation(format!(
                                "wave {wave_idx}: write-write overlap between '{}' ('{wa}') and '{}' ('{wb}')",
                                a.stage_id, b.stage_id
                            )));
                        }
                    }
                    // Check W_a ∩ R_b = ∅
                    for rb in &b.frame.read_footprint {
                        if paths_overlap(wa, rb) {
                            return Err(OrcaError::FrameViolation(format!(
                                "wave {wave_idx}: concurrent write-read hazard between '{}' write '{wa}' and '{}' read '{rb}'",
                                a.stage_id, b.stage_id
                            )));
                        }
                    }
                }

                // Check W_b ∩ R_a = ∅
                for wb in &b.frame.write_footprint {
                    for ra in &a.frame.read_footprint {
                        if paths_overlap(wb, ra) {
                            return Err(OrcaError::FrameViolation(format!(
                                "wave {wave_idx}: concurrent write-read hazard between '{}' write '{wb}' and '{}' read '{ra}'",
                                b.stage_id, a.stage_id
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// Validates a full `ContractIR` against Separation-Logic Frame Disjointness and (optionally) a Cargo `WorkspaceDagSnapshot`.
pub fn validate_contract_ir(
    contract: &ContractIR,
    dag: Option<&WorkspaceDagSnapshot>,
) -> OrcaResult<ContractValidationReport> {
    verify_wave_frame_disjointness(&contract.stages)?;

    let mut waves = BTreeMap::<u32, usize>::new();
    for s in &contract.stages {
        *waves.entry(s.wave_index).or_default() += 1;
    }

    let mut dag_checked = false;
    if let Some(snapshot) = dag {
        dag_checked = true;
        let dag_by_name: BTreeMap<&str, &orca_types::WorkspaceCrateNode> = snapshot
            .nodes
            .iter()
            .map(|n| (n.name.as_str(), n))
            .collect();

        // Track earliest wave producing changes to each crate.
        let mut crate_max_wave: BTreeMap<&str, u32> = BTreeMap::new();
        for stage in &contract.stages {
            if !dag_by_name.contains_key(stage.crate_name.as_str()) {
                return Err(OrcaError::ContractError(format!(
                    "stage '{}' references crate '{}' which is not a member of workspace DAG",
                    stage.stage_id, stage.crate_name
                )));
            }
            let entry = crate_max_wave
                .entry(stage.crate_name.as_str())
                .or_insert(stage.wave_index);
            if stage.wave_index > *entry {
                *entry = stage.wave_index;
            }
        }

        // Enforce topological wave ordering: if stage targets crate C that depends on internal crate D
        // also modified in this contract, D must settle in an earlier wave (`wave(D) < wave(C)`).
        for stage in &contract.stages {
            if let Some(node) = dag_by_name.get(stage.crate_name.as_str()) {
                for dep in &node.internal_deps {
                    if let Some(&dep_wave) = crate_max_wave.get(dep.as_str())
                        && dep_wave >= stage.wave_index
                    {
                        return Err(OrcaError::ContractError(format!(
                            "DAG wave ordering violation: stage '{}' (crate '{}', wave {}) depends on crate '{}' which settles in wave {}",
                            stage.stage_id, stage.crate_name, stage.wave_index, dep, dep_wave
                        )));
                    }
                }
            }
        }
    }

    Ok(ContractValidationReport {
        contract_id: contract.contract_id.clone(),
        contract_hash: contract.contract_hash(),
        wave_count: waves.len(),
        stage_count: contract.stages.len(),
        dag_checked,
    })
}
