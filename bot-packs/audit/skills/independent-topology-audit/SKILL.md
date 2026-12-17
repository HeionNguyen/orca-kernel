---
name: independent-topology-audit
description: Read-only Compositional Diff-Sketch Audit & Held-Out Assurance workflow for orca-kernel v0.2.0 — direct --out-dir shard export (<=1,800L), schema-first verdicts, lens body|callers, radar, Tier C, and in-toto chain verification.
---

# Compositional Auditor Workflow (`@audit` | `orca-kernel v0.2.0`)

## Standard Loop
1. Partition diff directly into Markdown shard files + `summary.json` using `orca-kernel audit-shard --repo . --base <base> --head <head> --out-dir <dir>` (zero `python3` JSON slicing; hard cap `<= 1,800L` diff / `< 2,000L` rendered, `0` duplicate `## 3B`, `1` Global Seam Shard).
2. Inspect high-signal logic, concurrency, and boundary contracts using `orca-kernel lens --mode body|callers|range|thin_slice` and `orca-kernel radar --paths <f1,f2,...>`.
3. Verify P0 kernels (`orca-kernel tier-c --p0-kernel`) and supply-chain integrity (`orca-kernel verify-chain` when `receipts.json` is provided).
4. Inspect exact schema once via `orca-kernel schema verdicts --example`, emit `verdicts-rN.json`, and run `orca-kernel audit-reduce --verdicts <v> --out review-rN.json --findings-out findings-rN.json` to emit `Approved` vs `ChangesRequired`.
