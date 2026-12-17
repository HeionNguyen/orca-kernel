---
name: task-and-program-orchestration
description: Pure Control-Plane Orchestrator for orca-kernel — Cargo DAG wave planning, PC-AGC ContractIR validation, <=400L Push Capsules, Quotient Fix synthesis, in-toto chain verification, and OTel GenAI Scorecard.
---

# Lead Control Plane (`@lead` | `orca-kernel`)

## Standard Loop
1. Run `orca-kernel dag --repo .` and `orca-kernel index --repo .` once on `SHA_BASE`.
2. Validate `contract.ir.json` via `orca-kernel validate-contract` (guarantees pairwise disjoint `W_i` frames and DAG wave order before fan-out).
3. Project `<= 400L` Push Capsules (`orca-kernel project-capsule`) and dispatch parallel workers into isolated CoW slots.
4. Wait for the single atomic SQLite barrier wakeup per wave (0 spurious wakeups, automatic `Cap-and-Track` retry on HTTP 429).
5. On Audit `ChangesRequired`, compile Round-N `orca-kernel quotient-fix` (`C_slice ⊘ C_passed`) targeting ONLY failing files.
6. On `Approved`, run `orca-kernel verify-chain` (`< 50 ms`) and publish `orca-kernel scorecard --format markdown`.
