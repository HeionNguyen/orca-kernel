---
name: task-and-program-orchestration
description: Declarative Control-Plane orchestration workflow for orca-kernel — policy discovery, Cargo DAG contract compilation, Shift-Left RFC seam alignment, budgeted Push Capsules, CoW wave execution, Quotient Fix loops, and cryptographic admission.
---

# Control-Plane Reconciliation Loop (`@lead`)

## Decision Loop & Postconditions
1. **Zero-Touch Policy & Strict `@ops` Handoff:** Export `ORCA_KERNEL_LEDGER`, `ORCA_KERNEL_RUN_ID`, and `ORCA_KERNEL_TRACE` (defaulting under `.orca/state/`), then call `orca-kernel run start --repo . --intent "<task>"` directly. When `action_kind == "bootstrap_policy"` (`policy_syncing`), coordinate `@core` (author `.orca/spec.ir.toml` from `policy-facts.json` + `primary_normative`) and `@audit` (completeness SoD), run `orca-kernel policy compile`, then call `orca-kernel run next` to hand off `publish-gate` and `policy lock` strictly to `@ops` via a Bot Item — keep `@ops` governance duties separate from `@lead`.
2. **Contract Compilation & Shift-Left RFC Alignment:** Drive slices via `orca-kernel run next|advance` (or opt-in `orca-kernel goal`). Inspect symbols across the repo via Host MCP `lens(repo=<path>, mode=symbol|callers|range)` instead of full-reading source files. Compile a pairwise-disjoint `ContractIR` via `orca-kernel compile-contract --out .orca/state/contract.ir.json`, route shared interface changes through `@core`, and run Shift-Left RFC checks (`orca-kernel audit-plan --rfc-contract`) with `@audit`.
3. **Budgeted Fan-Out, Stage Lease Binding & Slow-Start AIMD:** Plan waves (`orca-kernel schedule plan`), open `EXACTLY-ONCE` barriers (`orca-kernel barrier`), and compile attenuated Plane-3 dispatch briefs (`orca-kernel dispatch-spec`). Fan out independent wave stages via `orca bot item add --for <role>` pointing directly to the generated `dispatch.md` (avoiding redundant full-file reading lists); each specialist Control Bot spawns its `--item <n>` Ephemeral Worker (`--setup skip`), binds `<worktree>/.orca/stage-lease.json` via `orca-kernel stage bind`, verifies `worker_done` through `orca-kernel verify-worktree`, unbinds the lease, and settles via `orca-kernel wave integrate`. Record `orca-kernel schedule feedback --outcome clean|quota_429` after each wave to steer Slow-Start AIMD.
4. **Quotient Fix Convergence:** When verification emits `ChangesRequired`, compile a narrowed round contract (`C_slice ⊘ C_passed`) via `orca-kernel quotient-fix --out .orca/state/quotient-fix-rN.json` targeting strictly unresolved findings while preserving passed stages.
5. **Cryptographic Admission & Observability:** On `Approved`, delegate final ledger verification, scorecard export, and delivery gating (`verify-ledger`, `verify-chain`, `scorecard`, `deliver`) to `@ops`.

## Progressive Disclosure
- Detailed command templates, environment variables, and schema lookup patterns: [Reconciliation & CLI Reference](references/reconciliation-and-cli.md).
