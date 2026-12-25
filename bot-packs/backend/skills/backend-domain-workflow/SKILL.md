---
name: backend-domain-workflow
description: Isolated CoW Backend Domain Executor workflow for orca-kernel — policy-budgeted Push Capsule, semantic lens drill-down, scoped edits, policy-driven static radar, Selective Tier C formal checks, and cryptographic stage receipts.
---

# Backend Domain Execution Loop (`@backend`)

## Decision Loop & Postconditions
1. **Lens-First Semantic Inspection:** Read your projected Push Capsule once and use Host MCP `lens(repo=<path>, mode=skeleton|symbol|body|range|callers|thin_slice)` so context stays tightly focused on target symbols instead of full-reading entire crates.
2. **Stage-Bound Ephemeral Workers:** Dispatch heavy implementation strictly inside your write frame `W_i` by spawning Ephemeral Workers linked to your Bot Item (`orca orchestration worker-start --item <n> --worktree new-child --setup skip`), immediately binding `<worktree>/.orca/stage-lease.json` via `orca-kernel stage bind` (activating Worker MCP `lens` + surgical `edit_in_frame`), and pointing the worker directly to its generated `dispatch.md` without redundant full-file read lists. Reply `NO_REPLY` on intermediate item updates.
3. **Static Radar & Selective Formal Oracles:** Run `orca-kernel radar --repo . --paths <changed_files>` to verify zero blocking findings against active policy predicates (`critical_rt_paths`, panic hygiene, secret/safety checks). For high-risk kernels (`unsafe`, lock-free, FFI, concurrency), run `orca-kernel tier-c --p0-kernel`.
4. **TCB Airlock Verification & Lease Release:** Treat `worker_done` strictly as a candidate signal — run `orca-kernel verify-worktree` so the TCB independently enforces `git diff ⊆ W_i`, held-out immutability, hermetic sandboxed public + held-out + mutation oracles, TCB receipt minting, and barrier settlement, then release the lease via `orca-kernel stage unbind`.

## Progressive Disclosure
- Exact `lens`, `radar`, `tier-c`, `dispatch-spec`, `stage bind|unbind`, and `verify-worktree` templates: [Domain Execution & Oracles Reference](references/domain-execution-and-oracles.md).
