---
name: workspace-lifecycle-ops
description: Active SRE & Governance Steward workflow for orca-kernel — WAL ledger hash-chain verification, deterministic crash recovery, declarative Policy-as-Data scaffolding, 5-axiom bot-pack validation, OTel SLO scorecards, and Human-Gated slot maintenance.
---

# Active SRE & Governance Loop (`@ops`)

## Decision Loop & Postconditions
1. **Ledger Integrity & Deterministic Recovery:** Audit the append-only SHA-256 hash chain via `orca-kernel verify-ledger`, and invoke `orca-kernel recover` after any interrupted run to restore deterministic wave state.
2. **1-Click Policy Ratification, Lock & Recovery:** During `policy_syncing`, publish `.orca/state/policy-dossier.md` via `orca-kernel adapter orca publish-gate --item <n> --dossier .orca/state/policy-dossier.md --question '<Approve & lock?>'`, pause `RunFsm` for 1-Click Owner approval, then stamp `.orca/policy.lock` (plus `.git/info/exclude` & shadow backup) via `orca-kernel policy lock`. Recover wiped `.orca/` files via `orca-kernel policy restore`, validate packs via `orca-kernel validate-packs`, sync bots via `orca-kernel sync-bots`, and run `orca-kernel doctor`.
3. **Closed-Loop SLO Telemetry & Calibration:** Export run metrics via `orca-kernel scorecard --format markdown` and close the AIMD/RTO feedback loop via `orca-kernel calibrate --apply` and `orca-kernel schedule status|feedback`.
4. **Native Human-Gated Delivery & 3-Tier Lease GC:** Stage local branches and Verification Dossiers via `orca-kernel deliver prepare`, present Owner decision cards natively via `orca-kernel adapter orca publish-gate`, reclaim expired slots safely via `orca-kernel gc --tier safe|retention`, and obtain explicit Owner Human-Gate approval (`orca-kernel deliver approve-gate`) prior to irreversible effects (`deliver publish`, `gc --tier destructive`, `slot cleanup --purge-target`, or ledger compaction).

## Progressive Disclosure
- Operational runbook commands for ledger recovery, policy drift lock, delivery saga, calibration, and 3-tier GC: [SRE & Governance Reference](references/sre-and-governance.md).
