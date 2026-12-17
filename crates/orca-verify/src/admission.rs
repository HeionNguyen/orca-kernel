use std::collections::BTreeMap;

use orca_substrate::{SlotHandle, TreeSnapshot, verify_footprint_containment};
use orca_types::{
    AdmissionVerdict, AssuranceReceipt, ConfinementTier, InTotoLink, MutationSummary,
    ObligationProof, OracleEvidence, OracleTier, OrcaError, OrcaResult, StageContract,
    now_epoch_ms,
};

/// Mints an `in-toto`-style Candidate-Bound `AssuranceReceipt` bound cryptographically to:
/// - `contract_hash`
/// - `base_tree_hash` and freshly computed `candidate_tree_hash`
/// - exact `touched_files` checked against `stage.frame.write_footprint`
/// - every required `ObligationIR` and held-out `OracleEvidence`
#[allow(clippy::too_many_arguments)]
pub fn mint_assurance_receipt(
    receipt_id: String,
    run_id: String,
    task_id: String,
    stage: &StageContract,
    contract_hash: String,
    slot: &SlotHandle,
    confinement_tier: ConfinementTier,
    oracle_results: Vec<OracleEvidence>,
) -> OrcaResult<AssuranceReceipt> {
    let live_snap = TreeSnapshot::capture(&slot.slot_root)?;
    let diff = slot.base_snapshot.diff(&live_snap);
    let touched_files = diff.touched_all();

    let verdict = evaluate_admission(stage, &touched_files, &oracle_results);

    let mut receipt = AssuranceReceipt {
        receipt_id,
        run_id,
        task_id,
        stage_id: stage.stage_id.clone(),
        contract_hash,
        base_tree_hash: slot.base_snapshot.tree_hash(),
        candidate_tree_hash: live_snap.tree_hash(),
        touched_files,
        confinement_tier,
        provision_method: slot.provision_method,
        oracle_results,
        verdict,
        created_at_ms: now_epoch_ms(),
        receipt_digest: String::new(),
    };
    receipt.receipt_digest = receipt.compute_digest();
    Ok(receipt)
}

/// Independent fail-closed Admission Gate verifier (`S-VAA` Block 5).
///
/// Rejects tampered digests, stale candidate hashes (TOCTOU bypass), out-of-frame touched files,
/// missing required obligations, or failed visible/held-out oracles.
pub fn verify_assurance_receipt(
    receipt: &AssuranceReceipt,
    stage: &StageContract,
    expected_contract_hash: &str,
    live_candidate_tree_hash: &str,
) -> AdmissionVerdict {
    if !receipt.verify_digest() {
        return AdmissionVerdict::RejectedReceiptTampered;
    }
    if receipt.contract_hash != expected_contract_hash
        || receipt.candidate_tree_hash != live_candidate_tree_hash
        || receipt.stage_id != stage.stage_id
    {
        return AdmissionVerdict::RejectedStaleCandidate;
    }
    evaluate_admission(stage, &receipt.touched_files, &receipt.oracle_results)
}

/// Mints a full `in-toto` v2 Supply-Chain Link (`orca.assurance-receipt/v2`) chaining
/// `materials_tree_sha -> products_tree_sha` with an explicit `obligation_matrix`,
/// `MutationSummary` (`Tier B+`), `early_cutoff_eligible`, and `radar_blocking_count`.
#[allow(clippy::too_many_arguments)]
pub fn mint_in_toto_link(
    in_toto_step: String,
    run_id: String,
    task_id: String,
    stage: &StageContract,
    contract_ir_sha: String,
    materials_tree_sha: String,
    products_tree_sha: String,
    interface_sha_changed: bool,
    oracle_results: &[OracleEvidence],
    mutation_summary: Option<MutationSummary>,
    radar_blocking_count: u32,
    downgrade_label: Option<String>,
) -> InTotoLink {
    let evidence_by_id: BTreeMap<&str, &OracleEvidence> = oracle_results
        .iter()
        .map(|ev| (ev.oracle_id.as_str(), ev))
        .collect();

    let mut obligation_matrix = Vec::with_capacity(stage.obligations.len());
    let mut any_missing = false;
    let mut any_visible_failed = false;
    let mut any_held_out_failed = false;

    for obl in &stage.obligations {
        let ev_opt = evidence_by_id.get(obl.oracle_id.as_str()).copied();
        let (passed, includes_held_out) = match ev_opt {
            Some(ev) => {
                if !ev.passed && obl.required {
                    if ev.is_held_out {
                        any_held_out_failed = true;
                    } else {
                        any_visible_failed = true;
                    }
                }
                (ev.passed, ev.is_held_out)
            }
            None => {
                if obl.required {
                    any_missing = true;
                }
                (false, false)
            }
        };

        let tier = if mutation_summary.is_some() {
            OracleTier::TierBPlus
        } else {
            OracleTier::TierB
        };

        obligation_matrix.push(ObligationProof {
            obligation_id: obl.obligation_id.clone(),
            assurance_tier: tier,
            downgrade_label: downgrade_label.clone(),
            oracle_ids: vec![obl.oracle_id.clone()],
            includes_held_out,
            fresh_for_tree: products_tree_sha.clone(),
            passed,
        });
    }

    // Check any standalone held-out oracles not directly bound to an obligation ID.
    for ev in oracle_results {
        if ev.is_held_out && !ev.passed {
            any_held_out_failed = true;
        }
    }

    let mutation_survived = mutation_summary
        .as_ref()
        .is_some_and(|m| m.survived > 0);

    let verdict = if any_held_out_failed {
        AdmissionVerdict::RejectedHeldOutFailed
    } else if any_missing {
        AdmissionVerdict::RejectedMissingObligation
    } else if any_visible_failed || radar_blocking_count > 0 {
        AdmissionVerdict::RejectedOracleFailed
    } else if mutation_survived {
        AdmissionVerdict::RejectedMutationSurvived
    } else {
        AdmissionVerdict::Admitted
    };

    let mut link = InTotoLink {
        schema: "orca.assurance-receipt/v2".to_string(),
        in_toto_step,
        run_id,
        task_id,
        stage_id: stage.stage_id.clone(),
        contract_ir_sha,
        materials_tree_sha,
        products_tree_sha,
        interface_sha_changed,
        early_cutoff_eligible: !interface_sha_changed,
        obligation_matrix,
        mutation_summary,
        radar_blocking_count,
        verdict,
        created_at_ms: now_epoch_ms(),
        link_digest: String::new(),
    };
    link.link_digest = link.compute_digest();
    link
}

/// Verifies an ordered end-to-end `in-toto` Link chain (`materials -> products`) in `< 50 ms`
/// with `0` LLM tokens:
/// 1. Every link's cryptographic `link_digest` MUST verify cleanly.
/// 2. Every link MUST carry `verdict == Admitted` and `radar_blocking_count == 0`.
/// 3. Every `ObligationProof` MUST be `passed` and `fresh_for_tree == link.products_tree_sha`.
/// 4. Sequential continuity: `links[0].materials_tree_sha == expected_base_sha`,
///    `links[i].products_tree_sha == links[i + 1].materials_tree_sha`, and
///    `links.last().products_tree_sha == expected_final_sha`.
pub fn verify_in_toto_chain(
    links: &[InTotoLink],
    expected_base_sha: &str,
    expected_final_sha: &str,
) -> OrcaResult<()> {
    if links.is_empty() {
        return Err(OrcaError::Verification(
            "in-toto receipt chain is empty".to_string(),
        ));
    }

    let mut expected_material = expected_base_sha;
    for (idx, link) in links.iter().enumerate() {
        if !link.verify_digest() {
            return Err(OrcaError::Verification(format!(
                "in-toto link[{idx}] ('{}') digest tampered",
                link.in_toto_step
            )));
        }
        if link.verdict != AdmissionVerdict::Admitted {
            return Err(OrcaError::Verification(format!(
                "in-toto link[{idx}] ('{}') not admitted ({:?})",
                link.in_toto_step, link.verdict
            )));
        }
        if link.radar_blocking_count > 0 {
            return Err(OrcaError::Verification(format!(
                "in-toto link[{idx}] ('{}') has {} blocking radar finding(s)",
                link.in_toto_step, link.radar_blocking_count
            )));
        }
        if link.materials_tree_sha != expected_material {
            return Err(OrcaError::Verification(format!(
                "in-toto chain discontinuity at link[{idx}] ('{}'): expected materials '{}', got '{}'",
                link.in_toto_step, expected_material, link.materials_tree_sha
            )));
        }
        for proof in &link.obligation_matrix {
            if !proof.passed {
                return Err(OrcaError::Verification(format!(
                    "in-toto link[{idx}] obligation '{}' did not pass",
                    proof.obligation_id
                )));
            }
            if proof.fresh_for_tree != link.products_tree_sha {
                return Err(OrcaError::Verification(format!(
                    "in-toto link[{idx}] obligation '{}' stale (fresh_for='{}', products='{}')",
                    proof.obligation_id, proof.fresh_for_tree, link.products_tree_sha
                )));
            }
        }
        expected_material = &link.products_tree_sha;
    }

    if expected_material != expected_final_sha {
        return Err(OrcaError::Verification(format!(
            "in-toto final product hash mismatch: expected '{}', got '{}'",
            expected_final_sha, expected_material
        )));
    }
    Ok(())
}

fn evaluate_admission(
    stage: &StageContract,
    touched_files: &[String],
    oracle_results: &[OracleEvidence],
) -> AdmissionVerdict {
    if verify_footprint_containment(touched_files, &stage.frame.write_footprint).is_err() {
        return AdmissionVerdict::RejectedFrameViolation;
    }

    let evidence_by_id: BTreeMap<&str, &OracleEvidence> = oracle_results
        .iter()
        .map(|ev| (ev.oracle_id.as_str(), ev))
        .collect();

    for obl in &stage.obligations {
        if !obl.required {
            continue;
        }
        match evidence_by_id.get(obl.oracle_id.as_str()) {
            None => return AdmissionVerdict::RejectedMissingObligation,
            Some(ev) if !ev.passed => {
                return if ev.is_held_out {
                    AdmissionVerdict::RejectedHeldOutFailed
                } else {
                    AdmissionVerdict::RejectedOracleFailed
                };
            }
            Some(_) => {}
        }
    }

    for ev in oracle_results {
        if ev.is_held_out && !ev.passed {
            return AdmissionVerdict::RejectedHeldOutFailed;
        }
    }

    AdmissionVerdict::Admitted
}
