---
name: platform-contract-and-docs
description: Contract Steward & Merge-Queue workflow for orca-kernel — interface-first shared DTO/trait design, semantic lens inspection, policy-driven boundary radar, transactional wave integration, and receipt provenance.
---

# Contract & Merge-Queue Loop (`@core`)

## Decision Loop & Postconditions
1. **Lens-First Context & Canonical Spec IR:** Use Host MCP `lens(repo=<path>, mode=skeleton|symbol|body|range|callers)` to inspect interfaces cleanly. During `policy_syncing`, read `.orca/state/policy-facts.json` + `primary_normative`/`gate_script`/`ci_workflow` first, pull only targeted `reference_doc` ranges via MCP `lens(repo=<path>, mode="range")` using the `L<n>:` headings, inspect the schema via `orca-kernel schema spec-ir --example`, author `.orca/spec.ir.toml` (putting workspace-wide `clippy`/`test` gates at `scope = "wave"` and fast local gates at `scope = "stage"`), and compile via `orca-kernel policy compile --repo .` until `Q4 == 0` and `Q3 == 0`.
2. **Stage-Bound Ephemeral Workers:** Supervise shared protocol types and thin application wiring strictly within your write frame `W_i` by spawning `--item <n>` Ephemeral Workers (`orca orchestration worker-start --item <n> --worktree new-child --setup skip`), immediately binding `<worktree>/.orca/stage-lease.json` via `orca-kernel stage bind` so Worker MCP (`lens` + surgical `edit_in_frame`) activates, and passing the generated `dispatch.md` directly without bloated full-file reading lists.
3. **Policy Radar & Reproducible Wave Integration:** Run `orca-kernel radar --repo . --paths <changed_files>` to verify zero policy violations. When integrating parallel TCB-verified domain waves, merge disjoint worktree patches atomically onto `orca/<run_id>` via `orca-kernel wave integrate`.
4. **TCB Airlock Verification & Lease Release:** Treat `worker_done` strictly as a candidate signal — run `orca-kernel verify-worktree` so the TCB verifies `git diff ⊆ W_i`, runs hermetic sandboxed oracles, mints the `AssuranceReceipt`, and settles the barrier, then release the lease via `orca-kernel stage unbind`.

## Progressive Disclosure
- Interface validation patterns, Policy Triangulation, stage lease binding, and transactional wave integration: [Interface & Merge Queue Reference](references/interface-and-merge-queue.md).
