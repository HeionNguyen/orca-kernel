---
name: backend-domain-workflow
description: Isolated CoW Backend Domain Executor workflow for orca-kernel — policy-budgeted Push Capsule, semantic lens drill-down, scoped edits, policy-driven static radar, Selective Tier C formal checks, and cryptographic stage receipts.
---

# Backend Domain Execution Loop (`@backend`)

## Decision Loop & Postconditions
1. **Capsule & Semantic Inspection:** Read your projected Push Capsule once, then drill into exact definitions and callers via `orca-kernel lens --mode symbol|body|range|callers|thin_slice` so context stays focused on relevant symbols.
2. **Scoped Implementation in CoW Isolation:** Apply changes strictly inside your assigned write frame `W_i` (via MCP `edit_in_frame` when `serve-mcp` is active, inside your isolated CoW slot, or by delegating attenuated Plane-3 pods via `orca-kernel dispatch-spec`). Keep resource bounds explicit, errors typed, and critical-path invariants verified according to the repository's `.orca/policy.toml`.
3. **Static Radar & Selective Formal Oracles:** Run `orca-kernel radar --repo . --paths <changed_files>` to verify zero blocking findings against active policy predicates (`critical_rt_paths`, panic hygiene, secret/safety checks). For high-risk kernels (`unsafe`, lock-free, FFI, concurrency), run `orca-kernel tier-c --p0-kernel`.
4. **Scoped Verification & Evidence:** Pass scoped build, lint, and test suites, then record completion via `orca-kernel mint-receipt` and `orca-kernel record-event`.

## Progressive Disclosure
- Exact `lens`, `radar`, `tier-c`, `dispatch-spec`, and CoW `slot` invocation templates: [Domain Execution & Oracles Reference](references/domain-execution-and-oracles.md).
