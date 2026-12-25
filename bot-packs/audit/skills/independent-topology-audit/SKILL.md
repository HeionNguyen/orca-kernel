---
name: independent-topology-audit
description: Read-only Adversarial Verification & Shift-Left Seam Audit workflow for orca-kernel — policy-driven audit sharding, semantic lens drill-down, static radar, Selective Tier C formal checks, in-toto chain verification, and deterministic verdict reduction.
---

# Adversarial Verification & Audit Loop (`@audit`)

## Decision Loop & Postconditions
1. **Targeted Canonical Spec IR Completeness & Shift-Left RFC Review:** During `policy_syncing`, independently cross-check `.orca/spec.ir.toml` against `.orca/state/policy-facts.json`, `primary_normative`/`gate_script`/`ci_workflow`, and targeted `provenance` sections via Host MCP `lens(repo=<path>, mode="range")` (avoiding redundant full-reads of every `reference_doc`) to ensure zero omitted `P0` boundaries, verification gates, or hidden doc contradictions (Clark-Wilson SoD). Before parallel domain coding begins, run `orca-kernel audit-plan --repo . --rfc-contract .orca/state/contract.ir.json` and inspect cross-tier DTOs via Host MCP `lens(repo=<path>, mode=symbol|callers)`.
2. **Risk-Weighted Audit Planning & Read-Only Worker Sharding:** Plan and partition the target git diff into bounded domain shards plus 1 Global Seam Shard via `orca-kernel audit-plan --repo . --base <base> --head <head> --out-dir <dir>` (or `orca-kernel audit-shard`), honoring `.orca/policy.toml` topology, radar rules, and shard token budgets. Run multi-shard inspections in independent read-only Ephemeral Workers (`orca orchestration worker-start --item <n> --setup skip` + read-only `orca-kernel stage bind --pack audit`).
3. **Risk-Focused Semantic Inspection & Formal Oracles:** Inspect high-risk paths (concurrency, `unsafe`/FFI, critical paths, cross-tier seams) via Host MCP `lens(mode=body|callers|range|thin_slice)` and `orca-kernel radar --paths <files>`. Run `orca-kernel tier-c --p0-kernel` for high-assurance kernels and `orca-kernel verify-chain` whenever `receipts.json` is supplied.
4. **Schema-First Deterministic Reduction:** Verify the exact verdict schema via `orca-kernel schema verdicts --example`, write `verdicts-rN.json`, and run `orca-kernel audit-reduce --verdicts verdicts-rN.json --out review-rN.json --findings-out findings-rN.json` to produce an auditable `Approved` or `ChangesRequired` gate decision.

## Progressive Disclosure
- Exact `audit-plan`, `audit-shard`, `audit-reduce`, `stage bind --pack audit`, `schema verdicts`, and `verify-chain` templates: [Audit & Verdict Protocol Reference](references/audit-and-verdict-protocol.md).
