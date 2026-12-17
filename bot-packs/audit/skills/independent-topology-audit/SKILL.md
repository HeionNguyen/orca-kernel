---
name: independent-topology-audit
description: Read-only Compositional Diff-Sketch Audit & Held-Out Assurance workflow for orca-kernel — <=1,800L Directed Obligation Shards, 6-class 0-token radar, in-toto chain verification, and Deterministic Gate Ship Reducer.
---

# Compositional Auditor Workflow (`@audit` | `orca-kernel`)

## Standard Loop
1. Partition diff with `orca-kernel audit-shard` (hard cap `<= 1,800L` diff / `< 2,000L` rendered, `0` duplicate `## 3B`, `1` Global Seam Shard, 0-token 6-class radar included).
2. Inspect high-signal logic, concurrency, and boundary contracts using `Diff Sketch` and MCP `lens(mode="callers", context_lines=3)`.
3. Verify P0 kernels (`orca-kernel tier-c --p0-kernel`) and supply-chain integrity (`orca-kernel verify-chain`).
4. Submit typed `ShardVerdict` (`P0 / P1 / P2`) and run `orca-kernel audit-reduce` to emit `Approved` vs `ChangesRequired`.
