use orca_intel::StackedFactStore;
use orca_types::{
    AuditFileDiff, FileRiskProfile, FindingSeverity, RadarFinding, RiskTier, SemanticDiffSketch,
    WorkspacePolicy, glob_match,
};

/// Computes deterministic Risk-Weighted Audit Score for a changed file:
/// `RiskScore(f) = 35*I[unsafe/FFI] + 30*I[RT/concurrency] + 20*I[cross-tier seam] + min(15, 3*FanIn) + min(20, 5*DeltaAPI)`.
pub fn compute_file_risk_profile(
    file: &AuditFileDiff,
    policy: &WorkspacePolicy,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
    store: Option<&StackedFactStore>,
) -> FileRiskProfile {
    let mut has_unsafe_or_ffi = false;
    let mut is_rt_or_concurrency = policy
        .radar
        .critical_rt_paths
        .iter()
        .any(|pat| glob_match(pat, &file.rel_path));

    for hunk in &file.hunks_u3 {
        if !has_unsafe_or_ffi
            && (hunk.contains("unsafe ")
                || hunk.contains("unsafe{")
                || hunk.contains("extern \"C\"")
                || hunk.contains("std::ptr::")
                || hunk.contains("core::ptr::")
                || hunk.contains("std::ffi::")
                || hunk.contains("libc::")
                || hunk.contains("mmap")
                || hunk.contains("MaybeUninit")
                || hunk.contains("transmute"))
        {
            has_unsafe_or_ffi = true;
        }
        if !is_rt_or_concurrency
            && (hunk.contains("Atomic")
                || hunk.contains("Ordering::")
                || hunk.contains("Mutex")
                || hunk.contains("RwLock")
                || hunk.contains("Condvar")
                || hunk.contains("tokio::spawn")
                || hunk.contains("thread::spawn")
                || hunk.contains("UnsafeCell")
                || hunk.contains("Arc<"))
        {
            is_rt_or_concurrency = true;
        }
    }

    let api_delta_count: u32 = diff_sketch
        .map(|s| {
            s.public_api_changes
                .iter()
                .filter(|c| c.rel_path == file.rel_path)
                .count() as u32
        })
        .unwrap_or(0);

    let mut fan_in_callers: u32 = diff_sketch
        .map(|s| {
            s.directed_impact
                .iter()
                .filter(|imp| {
                    s.public_api_changes.iter().any(|c| {
                        c.rel_path == file.rel_path && c.qualified_name == imp.changed_symbol
                    })
                })
                .map(|imp| imp.direct_callers.len() as u32)
                .sum()
        })
        .unwrap_or(0);

    if fan_in_callers == 0
        && let Some(st) = store
        && let Ok(nodes) = st.list_file_nodes(&file.rel_path)
    {
        for node in nodes.iter().take(4) {
            if let Ok(hits) = st.find_callers_inline(&node.name, 0, 10) {
                fan_in_callers = fan_in_callers.saturating_add(hits.len() as u32);
            }
        }
    }

    let has_blocking_radar = radar_findings.iter().any(|rf| {
        rf.rel_path == file.rel_path
            && matches!(rf.severity, FindingSeverity::P0 | FindingSeverity::P1)
    });
    let (tier_tag, _owner) = policy.topology.classify(&file.crate_name, &file.rel_path);
    let is_cross_tier_seam = matches!(tier_tag.as_str(), "shared" | "glue")
        || api_delta_count > 0
        || has_blocking_radar;

    let risk_score = (if has_unsafe_or_ffi { 35 } else { 0 })
        + (if is_rt_or_concurrency { 30 } else { 0 })
        + (if is_cross_tier_seam { 20 } else { 0 })
        + (fan_in_callers.saturating_mul(3)).min(15)
        + (api_delta_count.saturating_mul(5)).min(20);

    let risk_tier = classify_risk_tier(risk_score);

    FileRiskProfile {
        rel_path: file.rel_path.clone(),
        risk_score,
        risk_tier,
        has_unsafe_or_ffi,
        is_rt_or_concurrency,
        is_cross_tier_seam,
        fan_in_callers,
        api_delta_count,
    }
}

pub(super) fn classify_risk_tier(score: u32) -> RiskTier {
    if score >= 45 {
        RiskTier::High
    } else if score >= 20 {
        RiskTier::Medium
    } else {
        RiskTier::Low
    }
}
