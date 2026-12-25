---
name: platform-contract-and-docs
description: Contract Steward & Merge-Queue workflow for orca-kernel — interface-first shared DTO/trait design, semantic lens inspection, policy-driven boundary radar, transactional wave integration, and receipt provenance.
---

# Contract & Merge-Queue Loop (`@core`)

## Decision Loop & Postconditions
1. **Context Acquisition & Canonical Spec IR Compilation:** Read your projected Push Capsule once and use `orca-kernel lens --mode symbol|body|range|callers` to inspect public interfaces and callers with minimal token overhead. During `policy_syncing` or boundary evolution, read `.orca/state/policy-facts.json` + raw normative docs, author/update `.orca/spec.ir.toml` (with `provenance` and `[[conflicts]]`, inspecting schema via `orca-kernel policy schema --spec-ir --example`), and compile deterministically via `orca-kernel policy compile --repo .` until `Q4 == 0` and `Q3 == 0`.
2. **Interface & Boundary Precision:** Supervise shared protocol types, typed error contracts, and thin application wiring strictly within your assigned write frame `W_i` by dispatching coding work to `--item <n>` Ephemeral Workers (`orca orchestration worker-start --item <n> --worktree new-child`) inheriting the UI-selected model, honoring the active dependency DAG (`orca-kernel dag`) and `.orca/policy.toml` invariants.
3. **Policy Radar & Reproducible Wave Integration:** Run `orca-kernel radar --repo . --paths <changed_files>` to verify zero policy violations (including any repo-defined entrypoint budgets or forbidden cross-layer imports). When integrating parallel TCB-verified domain waves, merge disjoint worktree patches atomically onto `orca/<run_id>` via `orca-kernel wave integrate`.
4. **TCB Airlock Verification:** Treat `worker_done` strictly as a candidate signal — run `orca-kernel verify-worktree` so the TCB verifies `git diff ⊆ W_i`, runs sandboxed oracles, mints the `AssuranceReceipt`, and settles the barrier.

## Progressive Disclosure
- Interface validation patterns, Policy Triangulation, transactional wave integration, and verification checklist: [Interface & Merge Queue Reference](references/interface-and-merge-queue.md).
