use std::collections::{BTreeMap, BTreeSet};

use orca_types::{
    AssumeGuarantee, AuditFinding, ContractIR, FrameSpec, ObligationIR, OrcaError, OrcaResult,
    StageContract, normalize_rel_path, path_is_within,
};

use crate::validator::verify_wave_frame_disjointness;

/// Quotient Fix Contract Compiler (`PC-AGC` Algebra: `C_fix = C_slice ⊘ C_passed`).
///
/// Synthesizes a minimal Round-N fix contract containing ONLY stages with unresolved `findings`,
/// strictly narrowing each stage's `write_footprint` to the exact finding files (monotonically
/// contained within the original stage's `write_footprint`) and replacing satisfied obligations
/// with targeted finding-repair obligations.
pub fn compile_quotient_fix_contract(
    original: &ContractIR,
    findings: &[AuditFinding],
    round_number: u32,
) -> OrcaResult<ContractIR> {
    if findings.is_empty() {
        return Err(OrcaError::ContractError(
            "cannot compile quotient fix contract from empty findings list".to_string(),
        ));
    }

    let orig_by_stage: BTreeMap<&str, &StageContract> = original
        .stages
        .iter()
        .map(|s| (s.stage_id.as_str(), s))
        .collect();

    let mut grouped: BTreeMap<&str, Vec<&AuditFinding>> = BTreeMap::new();
    for f in findings {
        if !orig_by_stage.contains_key(f.stage_id.as_str()) {
            return Err(OrcaError::ContractError(format!(
                "finding '{}' references unknown stage '{}'",
                f.finding_id, f.stage_id
            )));
        }
        grouped.entry(f.stage_id.as_str()).or_default().push(f);
    }

    let mut fix_stages = Vec::new();
    for (stage_id, stage_findings) in grouped {
        let Some(orig_stage) = orig_by_stage.get(stage_id).copied() else {
            continue;
        };

        // Narrow write_footprint strictly to finding paths AND verify each lies inside original W_i.
        let mut narrowed_writes = BTreeSet::new();
        for f in &stage_findings {
            let norm = normalize_rel_path(&f.rel_path)?;
            let within_orig = orig_stage
                .frame
                .write_footprint
                .iter()
                .any(|orig_w| path_is_within(&norm, orig_w));
            if !within_orig {
                return Err(OrcaError::FrameViolation(format!(
                    "quotient fix finding '{}' path '{norm}' escapes original stage '{}' write_footprint {:?}",
                    f.finding_id, stage_id, orig_stage.frame.write_footprint
                )));
            }
            narrowed_writes.insert(norm);
        }

        // Keep only public oracles needed to verify the repaired stage.
        let default_oracle_id = orig_stage
            .oracles
            .first()
            .map(|o| o.oracle_id.clone())
            .ok_or_else(|| {
                OrcaError::ContractError(format!(
                    "stage '{stage_id}' has no oracles to attach fix obligations"
                ))
            })?;

        let mut obligations = Vec::with_capacity(stage_findings.len());
        let mut guarantees = Vec::with_capacity(stage_findings.len());
        for f in &stage_findings {
            let obl_id = f
                .obligation_id
                .clone()
                .unwrap_or_else(|| format!("FIX-R{round_number}-{}", f.finding_id));
            let sym_note = f
                .symbol_hint
                .as_deref()
                .map(|s| format!(" [{s}]"))
                .unwrap_or_default();
            obligations.push(ObligationIR {
                obligation_id: obl_id,
                description: format!("[{:?}] {}{}: {}", f.severity, f.rel_path, sym_note, f.description),
                oracle_id: default_oracle_id.clone(),
                required: true,
            });
            guarantees.push(format!(
                "Resolve {} ({:?}) in {}{}",
                f.finding_id, f.severity, f.rel_path, sym_note
            ));
        }

        let frame = FrameSpec::new(
            orig_stage.frame.read_footprint.clone(),
            narrowed_writes.into_iter().collect(),
            orig_stage.frame.forbidden_footprint.clone(),
            orig_stage.frame.held_out_oracle_prefixes.clone(),
        )?;

        fix_stages.push(StageContract {
            stage_id: format!("{stage_id}.fix-r{round_number}"),
            wave_index: orig_stage.wave_index,
            crate_name: orig_stage.crate_name.clone(),
            objective: format!(
                "Quotient Fix Round {round_number} for {stage_id} ({} finding(s))",
                stage_findings.len()
            ),
            frame,
            assume_guarantee: AssumeGuarantee {
                assumes: orig_stage.assume_guarantee.assumes.clone(),
                guarantees,
            },
            obligations,
            oracles: orig_stage.oracles.clone(),
            tier: orig_stage.tier,
        });
    }

    let fix_contract = ContractIR::new(
        format!("{}.quotient-r{round_number}", original.contract_id),
        original.schema_version,
        original.repo_base_commit.clone(),
        fix_stages,
    )?;
    verify_wave_frame_disjointness(&fix_contract.stages)?;
    Ok(fix_contract)
}
