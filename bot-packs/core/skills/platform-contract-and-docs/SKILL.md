---
name: platform-contract-and-docs
description: Contract Steward & Merge-Queue workflow for orca-kernel — interface-first shared DTO/trait design, semantic lens inspection, policy-driven boundary radar, transactional wave integration, and receipt provenance.
---

# Contract & Merge-Queue Loop (`@core`)

## Decision Loop & Postconditions
1. **Context Acquisition & Policy Triangulation:** Read your projected Push Capsule once and use `orca-kernel lens --mode symbol|body|range|callers` to inspect public interfaces and callers with minimal token overhead. When workspace boundaries evolve, triangulate compiler facts and policy provenance via `orca-kernel policy extract-facts`, `orca-kernel policy reconcile`, and `orca-kernel policy check`.
2. **Interface & Boundary Precision:** Supervise shared protocol types, typed error contracts, and thin application wiring strictly within your assigned write frame `W_i` by dispatching coding work to `--item <n>` Ephemeral Workers (`orca orchestration worker-start --item <n> --worktree new-child`) inheriting the UI-selected model, honoring the active dependency DAG (`orca-kernel dag`) and `.orca/policy.toml` invariants.
3. **Policy Radar & Reproducible Integration:** Run `orca-kernel radar --repo . --paths <changed_files>` to verify zero policy violations (including any repo-defined entrypoint budgets or forbidden cross-layer imports). When integrating parallel domain waves, verify disjointness and commit cleanly via `orca-kernel slot commit` or transactional workspace merges.
4. **Workspace Gates & Provenance:** Pass workspace-level build, lint, and test oracles, verify candidate receipts (`orca-kernel verify-receipt` when provided), and emit stage evidence (`orca-kernel mint-receipt` + `orca-kernel record-event`).

## Progressive Disclosure
- Interface validation patterns, Policy Triangulation, transactional wave integration, and verification checklist: [Interface & Merge Queue Reference](references/interface-and-merge-queue.md).
