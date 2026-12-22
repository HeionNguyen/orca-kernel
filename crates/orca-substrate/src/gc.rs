use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::SystemTime;

use orca_types::{GcPolicy, GcReport, GcTier, OrcaResult, SlotLeaseRecord, SlotLeaseStatus};

/// 3-Tier Lease-Based Garbage Collector (`orca-kernel gc`):
/// - `GcTier::Safe`: Reclaims `slots/<id>`, `tmp/<id>`, `meta/<id>.json` for committed, aborted,
///   expired, or orphaned slots while skipping active unexpired leases and **preserving `targets/` & `kernel.sqlite`**.
/// - `GcTier::Retention`: Runs `Safe` + rotates oversized `otel.jsonl` beyond `policy.otel_rotate_mb` +
///   LRU-evicts non-active `targets/<id>` caches ONLY when total `targets/` exceeds `policy.target_cache_max_gb`.
/// - `GcTier::Destructive`: Runs `Safe` + purges ALL non-active `targets/<id>` Cargo caches
///   (caller MUST enforce Axiom 3 Human Gate before invoking `GcTier::Destructive`!).
pub fn run_garbage_collection(
    state_dir: &Path,
    trace_path: Option<&Path>,
    policy: &GcPolicy,
    leases: &[SlotLeaseRecord],
    tier: GcTier,
    now_ms: i64,
) -> OrcaResult<GcReport> {
    let slots_dir = state_dir.join("slots");
    let tmp_dir = state_dir.join("tmp");
    let meta_dir = state_dir.join("meta");
    let targets_dir = state_dir.join("targets");

    let lease_by_id: BTreeMap<&str, &SlotLeaseRecord> = leases
        .iter()
        .map(|l| (l.slot_id.as_str(), l))
        .collect();

    let mut active_unexpired: BTreeSet<String> = BTreeSet::new();
    for lease in leases {
        if lease.status == SlotLeaseStatus::Active && lease.lease_expires_at_ms > now_ms {
            active_unexpired.insert(lease.slot_id.clone());
        }
    }

    let mut candidate_slot_ids: BTreeSet<String> = BTreeSet::new();
    for dir in [&slots_dir, &tmp_dir] {
        if dir.is_dir() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    candidate_slot_ids.insert(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
    }

    let mut reclaimed_slots = Vec::new();
    let mut reclaimed_tmp_dirs = Vec::new();
    let mut reclaimed_targets = Vec::new();
    let mut rotated_traces = Vec::new();
    let mut skipped_active_slots = Vec::new();
    let mut bytes_reclaimed: u64 = 0;

    // Tier 1 (Safe Sweep): reclaim non-active or expired slot trees, tmp dirs, and meta files.
    for slot_id in candidate_slot_ids {
        let is_protected_active = lease_by_id.get(slot_id.as_str()).is_some_and(|l| {
            l.status == SlotLeaseStatus::Active && l.lease_expires_at_ms > now_ms
        });
        if is_protected_active {
            skipped_active_slots.push(slot_id);
            continue;
        }

        let slot_path = slots_dir.join(&slot_id);
        if slot_path.exists() {
            bytes_reclaimed = bytes_reclaimed.saturating_add(dir_size_bytes(&slot_path));
            fs::remove_dir_all(&slot_path)?;
            reclaimed_slots.push(slot_id.clone());
        }

        let slot_tmp = tmp_dir.join(&slot_id);
        if slot_tmp.exists() {
            bytes_reclaimed = bytes_reclaimed.saturating_add(dir_size_bytes(&slot_tmp));
            fs::remove_dir_all(&slot_tmp)?;
            reclaimed_tmp_dirs.push(slot_id.clone());
        }

        let meta_path = meta_dir.join(format!("{slot_id}.json"));
        if meta_path.is_file() {
            if let Ok(m) = fs::metadata(&meta_path) {
                bytes_reclaimed = bytes_reclaimed.saturating_add(m.len());
            }
            let _ = fs::remove_file(&meta_path);
        }
    }

    // Tier 2 (Retention): rotate oversized otel.jsonl + LRU-evict targets/ if total > target_cache_max_gb.
    if tier == GcTier::Retention {
        if let Some(trace) = trace_path
            && trace.is_file()
            && let Ok(meta) = fs::metadata(trace)
        {
            let max_bytes = policy.otel_rotate_mb.saturating_mul(1024 * 1024);
            if meta.len() > max_bytes {
                let backup = trace.with_extension(format!("{now_ms}.jsonl.bak"));
                fs::rename(trace, &backup)?;
                fs::write(trace, "")?;
                rotated_traces.push(backup.display().to_string());
            }
        }

        if targets_dir.is_dir() {
            let max_target_bytes = policy
                .target_cache_max_gb
                .saturating_mul(1024 * 1024 * 1024);
            let mut entries: Vec<(String, SystemTime, u64)> = Vec::new();
            let mut total_bytes: u64 = 0;

            for entry in fs::read_dir(&targets_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    let id = entry.file_name().to_string_lossy().into_owned();
                    let sz = dir_size_bytes(&path);
                    total_bytes = total_bytes.saturating_add(sz);
                    let mtime = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .unwrap_or(SystemTime::UNIX_EPOCH);
                    entries.push((id, mtime, sz));
                }
            }
            // Oldest first (LRU eviction).
            entries.sort_by_key(|(_, mtime, _)| *mtime);
            for (id, _, sz) in entries {
                if total_bytes <= max_target_bytes {
                    break;
                }
                if active_unexpired.contains(&id) {
                    continue;
                }
                let p = targets_dir.join(&id);
                if p.exists() {
                    fs::remove_dir_all(&p)?;
                    total_bytes = total_bytes.saturating_sub(sz);
                    bytes_reclaimed = bytes_reclaimed.saturating_add(sz);
                    reclaimed_targets.push(id);
                }
            }
        }
    }

    // Tier 3 (Destructive Purge): purge all non-active `targets/<id>` Cargo caches.
    if tier == GcTier::Destructive && targets_dir.is_dir() {
        for entry in fs::read_dir(&targets_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                let id = entry.file_name().to_string_lossy().into_owned();
                if active_unexpired.contains(&id) {
                    continue;
                }
                let sz = dir_size_bytes(&path);
                fs::remove_dir_all(&path)?;
                bytes_reclaimed = bytes_reclaimed.saturating_add(sz);
                reclaimed_targets.push(id);
            }
        }
    }

    // Record remaining preserved warm Cargo target caches.
    let mut preserved_targets = Vec::new();
    if targets_dir.is_dir() {
        for entry in fs::read_dir(&targets_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                preserved_targets.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }

    reclaimed_slots.sort();
    reclaimed_tmp_dirs.sort();
    reclaimed_targets.sort();
    preserved_targets.sort();
    skipped_active_slots.sort();

    Ok(GcReport {
        tier,
        reclaimed_slots,
        reclaimed_tmp_dirs,
        reclaimed_targets,
        rotated_traces,
        preserved_targets,
        skipped_active_slots,
        bytes_reclaimed,
    })
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total: u64 = 0;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        }
    }
    total
}
