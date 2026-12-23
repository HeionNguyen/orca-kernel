use std::collections::{BTreeMap, BTreeSet};

use orca_types::{
    AuditFinding, FindingSeverity, InTotoLink, RadarFinding, ReducedAuditReport, ShardVerdict,
    ShipVerdict, TopologyPolicy,
};

use crate::admission::verify_in_toto_chain;

/// Deterministic Audit Reducer & Gate Ship (`S-VAA` Block 5).
///
/// 1. Merges findings across all Domain Shards, Global Seam Shard, and blocking 0-Token Static Radar.
/// 2. Deterministically deduplicates findings by `(rel_path, canonical_key)`, promoting to the
///    highest reported severity (`P0 > P1 > P2`) so cross-shard duplicates never inflate counts.
/// 3. Verifies the `in-toto` Link supply-chain (`materials -> products`) when receipts are supplied.
/// 4. Computes `ShipVerdict`:
///    - `BlockedReceiptChain` if the `in-toto` chain fails verification.
///    - `ChangesRequired` if `p0_count > 0 || p1_count > 0`.
///    - `Approved` iff `p0_count == 0 && p1_count == 0 && in_toto_chain_valid`.
#[allow(clippy::too_many_arguments)]
pub fn reduce_audit_verdicts(
    run_id: &str,
    round: u32,
    shard_verdicts: &[ShardVerdict],
    radar_findings: &[RadarFinding],
    in_toto_links: &[InTotoLink],
    expected_base_sha: Option<&str>,
    expected_final_sha: Option<&str>,
    topology: &TopologyPolicy,
) -> ReducedAuditReport {
    // Canonical dedup map: `(rel_path, finding_dedup_key) -> (AuditFinding, owner_role)`
    let mut dedup: BTreeMap<(String, String), (AuditFinding, String)> = BTreeMap::new();

    for sv in shard_verdicts {
        for f in &sv.findings {
            let key = dedup_key(f);
            let owner = derive_owner_for_finding(&sv.owner_role, &f.rel_path, topology);
            merge_finding(&mut dedup, key, f.clone(), owner);
        }
    }

    // Merge blocking P0/P1 static radar findings automatically (0 LLM tokens!).
    for rf in radar_findings {
        if rf.severity == FindingSeverity::P2 {
            continue;
        }
        let crate_name = infer_crate(&rf.rel_path);
        let (_tier, owner) = topology.classify(&crate_name, &rf.rel_path);
        let finding = AuditFinding {
            finding_id: format!("{}:L{}", rf.rule_id, rf.line),
            severity: rf.severity,
            stage_id: format!("stage.{crate_name}"),
            rel_path: rf.rel_path.clone(),
            symbol_hint: rf.enclosing.clone(),
            obligation_id: Some(rf.rule_id.clone()),
            description: rf.message.clone(),
        };
        let key = (
            rf.rel_path.clone(),
            format!("radar:{}:L{}", rf.rule_id, rf.line),
        );
        merge_finding(&mut dedup, key, finding, owner);
    }

    let mut deduplicated_findings: Vec<AuditFinding> = Vec::with_capacity(dedup.len());
    let mut owners_required_set = BTreeSet::new();
    let mut p0_count = 0usize;
    let mut p1_count = 0usize;
    let mut p2_count = 0usize;

    for (_k, (finding, owner)) in dedup {
        match finding.severity {
            FindingSeverity::P0 => {
                p0_count += 1;
                owners_required_set.insert(owner);
            }
            FindingSeverity::P1 => {
                p1_count += 1;
                owners_required_set.insert(owner);
            }
            FindingSeverity::P2 => {
                p2_count += 1;
            }
        }
        deduplicated_findings.push(finding);
    }

    // Sort deterministically: P0 -> P1 -> P2, then finding_id.
    deduplicated_findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.finding_id.cmp(&b.finding_id))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    let in_toto_chain_valid = match (expected_base_sha, expected_final_sha) {
        (Some(base), Some(fin)) => verify_in_toto_chain(in_toto_links, base, fin).is_ok(),
        _ => in_toto_links.iter().all(|l| {
            l.verify_digest()
                && l.verdict == orca_types::AdmissionVerdict::Admitted
                && l.radar_blocking_count == 0
        }),
    };

    let verdict = if !in_toto_chain_valid {
        ShipVerdict::BlockedReceiptChain
    } else if p0_count > 0 || p1_count > 0 {
        ShipVerdict::ChangesRequired
    } else {
        ShipVerdict::Approved
    };

    let owners_required: Vec<String> = owners_required_set.into_iter().collect();
    let markdown = render_review_markdown(
        run_id,
        round,
        verdict,
        p0_count,
        p1_count,
        p2_count,
        &owners_required,
        in_toto_chain_valid,
        &deduplicated_findings,
    );

    ReducedAuditReport {
        run_id: run_id.to_string(),
        round,
        verdict,
        p0_count,
        p1_count,
        p2_count,
        deduplicated_findings,
        owners_required,
        in_toto_chain_valid,
        radar_findings_count: radar_findings.len(),
        markdown,
    }
}

fn dedup_key(f: &AuditFinding) -> (String, String) {
    let norm_id = f.finding_id.trim().to_ascii_lowercase();
    let norm_sym = f
        .symbol_hint
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let key_part = if !norm_id.is_empty() {
        norm_id
    } else if !norm_sym.is_empty() {
        norm_sym
    } else {
        f.description.trim().to_ascii_lowercase()
    };
    (f.rel_path.clone(), key_part)
}

fn merge_finding(
    map: &mut BTreeMap<(String, String), (AuditFinding, String)>,
    key: (String, String),
    incoming: AuditFinding,
    owner: String,
) {
    match map.get_mut(&key) {
        Some((existing, existing_owner)) => {
            // Escalate severity if incoming is stricter (`P0 < P1 < P2` by enum order).
            if incoming.severity < existing.severity {
                existing.severity = incoming.severity;
            }
            if existing_owner == "seam" && owner != "seam" {
                *existing_owner = owner;
            }
        }
        None => {
            map.insert(key, (incoming, owner));
        }
    }
}

fn derive_owner_for_finding(
    shard_owner: &str,
    rel_path: &str,
    topology: &TopologyPolicy,
) -> String {
    if shard_owner != "seam" && !shard_owner.is_empty() {
        return shard_owner.to_string();
    }
    let krate = infer_crate(rel_path);
    let (_tier, owner) = topology.classify(&krate, rel_path);
    owner
}

fn infer_crate(rel_path: &str) -> String {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() >= 2 && parts[0] == "crates" {
        return parts[1].to_string();
    }
    "root".to_string()
}

#[allow(clippy::too_many_arguments)]
fn render_review_markdown(
    run_id: &str,
    round: u32,
    verdict: ShipVerdict,
    p0: usize,
    p1: usize,
    p2: usize,
    owners: &[String],
    chain_valid: bool,
    findings: &[AuditFinding],
) -> String {
    let mut lines = vec![
        format!("# Audit Review Report — `{run_id}` (Round {round})"),
        format!(
            "- verdict: `{verdict:?}` | P0=`{p0}` | P1=`{p1}` | P2=`{p2}` | in_toto_chain_valid=`{chain_valid}`"
        ),
        format!(
            "- owners_required: `{}`",
            if owners.is_empty() {
                "none".to_string()
            } else {
                owners.join(", ")
            }
        ),
        "## Deduplicated Findings".to_string(),
    ];
    for f in findings {
        let sym = f
            .symbol_hint
            .as_deref()
            .map(|s| format!(" `{s}`"))
            .unwrap_or_default();
        lines.push(format!(
            "- [{:?}] `{}` ({}{}): {}",
            f.severity, f.finding_id, f.rel_path, sym, f.description
        ));
    }
    lines.join("\n")
}
