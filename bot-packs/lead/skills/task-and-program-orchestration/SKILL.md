---
name: task-and-program-orchestration
description: Pure Control-Plane Orchestrator for orca-kernel v0.2.0 — stateful ledger/OTel tracking, Cargo DAG contract compiler, <=400L Push Capsules, CoW slots, Quotient Fix, in-toto receipts, and GenAI Scorecard.
---

# Lead Control Plane (`@lead` | `orca-kernel v0.2.0`)

## Standard Loop
1. Export `ORCA_KERNEL_LEDGER`, `ORCA_KERNEL_RUN_ID`, and `ORCA_KERNEL_TRACE` (or pass `--ledger`/`--run-id`/`--trace`) so every CLI command populates `kernel.sqlite` and `otel.jsonl` automatically.
2. Run `orca-kernel init`, `orca-kernel dag --repo .`, and `orca-kernel index --repo . --db <db>` once on `SHA_BASE`.
3. Generate `contract.ir.json` directly via `orca-kernel compile-contract --repo . --slice-id <id> --base-sha <sha> --targets <crates> --goal <text> --out contract.ir.json` (never hand-probe schemas; use `orca-kernel schema <kind> --example` when needed).
4. Project `<= 400L` Push Capsules via `orca-kernel project-capsule --out <capsule.md>`, dispatch parallel workers into isolated CoW slots (`orca-kernel slot provision/exec/commit` or disjoint worktrees), and log settled stages via `orca-kernel record-event --kind task_passed` + `orca-kernel mint-receipt`.
5. On Audit `ChangesRequired`, run `orca-kernel quotient-fix --out quotient-fix-rN.json` (`C_slice ⊘ C_passed`) targeting ONLY failing files.
6. On `Approved`, run `orca-kernel verify-ledger`, `orca-kernel verify-chain`, and publish `orca-kernel scorecard --format markdown`.
