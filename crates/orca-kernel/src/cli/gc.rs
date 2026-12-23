use std::path::{Path, PathBuf};

use orca_engine::KernelEngine;
use orca_substrate::run_garbage_collection;
use orca_types::{
    GcTier, OrcaError, OrcaResult, SlotLeaseStatus, WorkspacePolicy, now_epoch_ms, sha256_parts,
};

pub fn handle_gc(
    repo: &Path,
    state_dir: &Path,
    tier_str: &str,
    gate_id: Option<&str>,
    ledger_opt: Option<PathBuf>,
    trace_opt: Option<&Path>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let tier = match tier_str.trim().to_ascii_lowercase().as_str() {
        "safe" => GcTier::Safe,
        "retention" => GcTier::Retention,
        "destructive" => GcTier::Destructive,
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported gc tier '{other}': expected safe|retention|destructive"
            )));
        }
    };

    let (pol, _) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let now = now_epoch_ms();
    let ledger = ledger_opt.unwrap_or_else(|| state_dir.join("kernel.sqlite"));

    if tier == GcTier::Destructive {
        let engine = KernelEngine::open(&ledger)?;
        let state_dir_s = state_dir.display().to_string();
        let action_hash = sha256_parts(&[b"gc_destructive", state_dir_s.as_bytes()]);
        let gid = gate_id.ok_or_else(|| {
            OrcaError::HumanGateError(format!(
                "gc --tier destructive requires an approved Human Gate for action_hash '{action_hash}' (pass --gate-id)"
            ))
        })?;
        engine.assert_human_gate_approved(gid, &action_hash, now)?;
    }

    let leases = if ledger.is_file() {
        KernelEngine::open(&ledger)?.list_slot_leases()?
    } else {
        Vec::new()
    };

    let report = run_garbage_collection(state_dir, trace_opt, &pol.gc, &leases, tier, now)?;

    if ledger.is_file()
        && let Ok(engine) = KernelEngine::open(&ledger)
    {
        for slot_id in &report.reclaimed_slots {
            let _ = engine.mark_slot_lease_status(slot_id, SlotLeaseStatus::Reclaimed);
        }
    }

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
