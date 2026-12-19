---
name: workspace-lifecycle-ops
description: Active SRE & Governance Steward workflow for orca-kernel — WAL ledger hash-chain verification, deterministic crash recovery, declarative Policy-as-Data scaffolding, 5-axiom bot-pack validation, OTel SLO scorecards, and Human-Gated slot maintenance.
---

# Active SRE & Governance Loop (`@ops`)

## Decision Loop & Postconditions
1. **Ledger Integrity & Deterministic Recovery:** Audit the append-only SHA-256 hash chain via `orca-kernel verify-ledger`, and invoke `orca-kernel recover` after any interrupted run to restore deterministic wave state.
2. **Policy & Pack Axiomatic Governance:** Scaffold or inspect repository policies via `orca-kernel init-policy` / `orca-kernel schema policy --example`, and verify installed bot packs against all 5 formal CS/OCap axioms via `orca-kernel validate-packs`.
3. **Closed-Loop SLO Telemetry:** Export run metrics via `orca-kernel scorecard --format markdown` (and JSON when automating), highlighting tool adherence, latency trends, and quota pressure for subsequent waves.
4. **Human-Gated Slot Maintenance:** Inspect active CoW shadow slots via `orca-kernel slot list` and reclaim finished slots via `orca-kernel slot cleanup`. Obtain explicit Owner Human-Gate approval prior to irreversible actions (`--purge-target` or ledger compaction).

## Progressive Disclosure
- Operational runbook commands for ledger recovery, policy validation, and slot maintenance: [SRE & Governance Reference](references/sre-and-governance.md).
