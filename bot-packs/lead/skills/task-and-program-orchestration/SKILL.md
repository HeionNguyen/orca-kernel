---
name: task-and-program-orchestration
description: Declarative Control-Plane orchestration workflow for orca-kernel — policy discovery, Cargo DAG contract compilation, Shift-Left RFC seam alignment, budgeted Push Capsules, CoW wave execution, Quotient Fix loops, and cryptographic admission.
---

# Control-Plane Reconciliation Loop (`@lead`)

## Decision Loop & Postconditions
1. **Zero-Touch Policy & Run Bootstrap:** Export `ORCA_KERNEL_LEDGER`, `ORCA_KERNEL_RUN_ID`, and `ORCA_KERNEL_TRACE` (defaulting under `.orca/state/`), then call `orca-kernel run start --repo . --intent "<task>"` directly (never ask the owner to run manual policy commands). If `action_kind == "bootstrap_policy"` (`policy_syncing`), coordinate `@core` (author `.orca/spec.ir.toml` from `.orca/state/policy-facts.json` + raw docs), `@audit` (completeness cross-check), TCB `orca-kernel policy compile`, and `@ops` (publish 1-Click `needs-you` gate card → `orca-kernel policy lock` → `run advance --state bootstrapped`), then run `orca-kernel dag` and `orca-kernel index`.
2. **Contract Compilation & Shift-Left RFC Alignment:** Drive standard slices via the Mealy controller (`orca-kernel run next|advance`) or opt-in multi-milestone supervisor (`orca-kernel goal`). Compile a DAG-ordered, pairwise-disjoint `ContractIR` via `orca-kernel compile-contract --out contract.ir.json`, route shared interface/ABI changes through `@core`, and run Shift-Left RFC seam checks (`orca-kernel audit-plan --rfc-contract`) with `@audit` prior to broad parallel fan-out.
3. **Budgeted Projection, Parallel Bot-Item Fan-Out & Wave Integration:** Plan Amdahl waves (`orca-kernel schedule plan`), open `EXACTLY-ONCE` countdown barriers (`orca-kernel barrier`), project policy-budgeted Push Capsules (`orca-kernel project-capsule`), and compile attenuated Plane-3 pod briefs (`orca-kernel dispatch-spec`). Fan out independent wave stages in parallel via `orca bot item add --for <role>` so each specialist Control Bot spawns its `--item <n>` Ephemeral Worker inheriting the UI-selected model, verifies `worker_done` through `orca-kernel verify-worktree` (TCB Airlock), and once all wave barriers settle, merges disjoint patches atomically via `orca-kernel wave integrate`.
4. **Quotient Fix Convergence:** When verification emits `ChangesRequired`, compile a narrowed round contract (`C_slice ⊘ C_passed`) via `orca-kernel quotient-fix --out quotient-fix-rN.json` targeting strictly unresolved findings while preserving passed stages.
5. **Cryptographic Admission & Observability:** On `Approved`, verify `orca-kernel verify-ledger` and `orca-kernel verify-chain`, then publish `orca-kernel scorecard --format markdown`.

## Progressive Disclosure
- Detailed command templates, environment variables, and schema lookup patterns: [Reconciliation & CLI Reference](references/reconciliation-and-cli.md).
