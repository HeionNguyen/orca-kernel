---
name: backend-domain-workflow
description: Isolated CoW Backend Domain Executor workflow for orca-kernel — policy-budgeted Push Capsule, semantic lens drill-down, scoped edits, policy-driven static radar, Selective Tier C formal checks, and cryptographic stage receipts.
---

# Backend Domain Execution Loop (`@backend`)

## Decision Loop & Postconditions
1. **Capsule & Semantic Inspection:** Read your projected Push Capsule once, then drill into exact definitions and callers via `orca-kernel lens --mode symbol|body|range|callers|thin_slice` so context stays focused on relevant symbols.
2. **Scoped Supervision via Ephemeral Workers:** Dispatch heavy implementation strictly inside your assigned write frame `W_i` to Ephemeral Workers linked to your Bot Item (`orca orchestration worker-start --item <n> --worktree new-child`, inheriting the UI-selected model and single Host `orca-kernel` MCP server) or compile attenuated Plane-3 pod briefs via `orca-kernel dispatch-spec`. Keep resource bounds explicit, errors typed, and critical-path invariants verified according to `.orca/policy.toml`; reply `NO_REPLY` on intermediate item updates.
3. **Static Radar & Selective Formal Oracles:** Run `orca-kernel radar --repo . --paths <changed_files>` to verify zero blocking findings against active policy predicates (`critical_rt_paths`, panic hygiene, secret/safety checks). For high-risk kernels (`unsafe`, lock-free, FFI, concurrency), run `orca-kernel tier-c --p0-kernel`.
4. **TCB Airlock Verification & Settlement:** Treat `worker_done` strictly as a candidate signal — run `orca-kernel verify-worktree` so the TCB independently enforces `git diff ⊆ W_i`, held-out immutability, sandboxed public + held-out + mutation oracles, TCB receipt minting, and barrier settlement.

## Progressive Disclosure
- Exact `lens`, `radar`, `tier-c`, `dispatch-spec`, and CoW `slot` invocation templates: [Domain Execution & Oracles Reference](references/domain-execution-and-oracles.md).
