---
name: workspace-lifecycle-ops
description: Active SRE & Governance Steward workflow for orca-kernel — WAL ledger hash-chain verification, deterministic crash recovery, declarative Policy-as-Data scaffolding, 5-axiom bot-pack validation, OTel SLO scorecards, and Human-Gated slot maintenance.
---

# Active SRE & Governance Loop (`@ops`)

## Decision Loop & Postconditions
1. **Ledger Integrity & Deterministic Recovery:** Audit the append-only SHA-256 hash chain via `orca-kernel verify-ledger`, and invoke `orca-kernel recover` after any interrupted run to restore deterministic wave state.
2. **Policy Drift Lock & Pack Governance:** Initialize, stamp, and verify repository policies via `orca-kernel policy init|lock|check` and `orca-kernel schema policy --example`, validate `~/.orca/kernel/packs/` against all 5 formal CS/OCap axioms via `orca-kernel validate-packs`, and synchronize UI-created Control Bots surgically via `orca-kernel sync-bots`.
3. **Closed-Loop SLO Telemetry & Calibration:** Export run metrics via `orca-kernel scorecard --format markdown` and close the AIMD/RTO feedback loop via `orca-kernel calibrate --apply` and `orca-kernel schedule status|feedback`.
4. **Native Human-Gated Delivery & 3-Tier Lease GC:** Stage local branches and Verification Dossiers via `orca-kernel deliver prepare`, present Owner decision cards natively via `orca bot item set <n> --status needs-you --comment-file <dossier.md> --ask '<question?>' --option 'Approve' --option 'Reject' --recommended 1`, reclaim expired slots safely via `orca-kernel gc --tier safe|retention`, and obtain explicit Owner Human-Gate approval (`orca-kernel deliver approve-gate`) prior to irreversible effects (`deliver publish`, `gc --tier destructive`, `slot cleanup --purge-target`, or ledger compaction).

## Progressive Disclosure
- Operational runbook commands for ledger recovery, policy drift lock, delivery saga, calibration, and 3-tier GC: [SRE & Governance Reference](references/sre-and-governance.md).
