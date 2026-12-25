---
name: frontend-ui-workflow
description: Isolated CoW UI & Client Domain Executor workflow for orca-kernel — policy-budgeted Push Capsule, semantic lens inspection, protocol-decoupled UI architecture, policy radar checks, deterministic headless tests, and stage receipts.
---

# UI & Client Domain Execution Loop (`@frontend`)

## Decision Loop & Postconditions
1. **Lens-First Semantic Inspection:** Read your projected Push Capsule once and use Host MCP `lens(repo=<path>, mode=skeleton|symbol|body|range|callers)` to inspect protocol DTOs, UI state structs, and component views cleanly instead of full-reading entire crates.
2. **Stage-Bound Ephemeral Workers:** Dispatch UI state, actions, and rendering work strictly inside your write frame `W_i` by spawning Ephemeral Workers linked to your Bot Item (`orca orchestration worker-start --item <n> --worktree new-child --setup skip`), immediately binding `<worktree>/.orca/stage-lease.json` via `orca-kernel stage bind` (activating Worker MCP `lens` + surgical `edit_in_frame`), and pointing the worker directly to its generated `dispatch.md`. Communicate with backend services exclusively through shared protocol interfaces and asynchronous channels; reply `NO_REPLY` on intermediate item updates.
3. **Policy Boundary Verification:** Run `orca-kernel radar --repo . --paths <changed_files>` to verify zero layer-inversion imports, Cargo DAG violations, or production panic hazards against `<repo>/.orca/policy.toml`.
4. **TCB Airlock Verification & Lease Release:** Treat `worker_done` strictly as a candidate signal — run `orca-kernel verify-worktree` so the TCB independently enforces `git diff ⊆ W_i`, held-out immutability, deterministic headless UI oracles, TCB receipt minting, and barrier settlement, then release the lease via `orca-kernel stage unbind`.

## Progressive Disclosure
- Protocol decoupling checks, targeted `lens` commands, `stage bind|unbind`, and `verify-worktree` patterns: [UI Decoupling & Testing Reference](references/ui-decoupling-and-testing.md).
