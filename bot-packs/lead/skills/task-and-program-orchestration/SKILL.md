---
name: task-and-program-orchestration
description: Declarative Control-Plane orchestration workflow for orca-kernel — policy discovery, Cargo DAG contract compilation, Shift-Left RFC seam alignment, budgeted Push Capsules, CoW wave execution, Quotient Fix loops, and cryptographic admission.
---

# Control-Plane Reconciliation Loop (`@lead`)

## Decision Loop & Postconditions
1. **Policy & Telemetry Bootstrap:** Export `ORCA_KERNEL_LEDGER`, `ORCA_KERNEL_RUN_ID`, and `ORCA_KERNEL_TRACE` (and ensure `.orca/policy.toml` exists or initialize one via `orca-kernel init-policy`). Initialize state with `orca-kernel init`, inspect topology via `orca-kernel dag`, and index symbols once on `SHA_BASE` via `orca-kernel index`.
2. **Contract Compilation & Shift-Left Alignment:** Compile a DAG-ordered, pairwise-disjoint `ContractIR` via `orca-kernel compile-contract --out contract.ir.json`. Route shared interface/ABI changes through the `ContractSteward` (`@core`) and invite early seam validation from the `AdversarialVerifier` (`@audit`) prior to broad parallel fan-out.
3. **Budgeted Projection & Elastic Dispatch:** Project policy-budgeted Push Capsules via `orca-kernel project-capsule --out <capsule.md>` (inheriting active `budgets.capsule_soft_lines` from `.orca/policy.toml`). Dispatch independent stages into isolated CoW slots (`orca-kernel slot`) or disjoint worktrees whenever parallel benefit exceeds coordination overhead, and record settled outcomes via `orca-kernel record-event` + `orca-kernel mint-receipt`.
4. **Quotient Fix Convergence:** When verification emits `ChangesRequired`, compile a narrowed round contract (`C_slice ⊘ C_passed`) via `orca-kernel quotient-fix --out quotient-fix-rN.json` targeting strictly unresolved findings while preserving passed stages.
5. **Cryptographic Admission & Observability:** On `Approved`, verify `orca-kernel verify-ledger` and `orca-kernel verify-chain`, then publish `orca-kernel scorecard --format markdown`.

## Progressive Disclosure
- Detailed command templates, environment variables, and schema lookup patterns: [Reconciliation & CLI Reference](references/reconciliation-and-cli.md).
