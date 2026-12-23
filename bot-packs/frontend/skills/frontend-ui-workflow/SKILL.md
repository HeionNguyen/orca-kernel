---
name: frontend-ui-workflow
description: Isolated CoW UI & Client Domain Executor workflow for orca-kernel — policy-budgeted Push Capsule, semantic lens inspection, protocol-decoupled UI architecture, policy radar checks, deterministic headless tests, and stage receipts.
---

# UI & Client Domain Execution Loop (`@frontend`)

## Decision Loop & Postconditions
1. **Capsule & Semantic Inspection:** Read your projected Push Capsule once and use `orca-kernel lens --mode symbol|body|range|callers` to inspect protocol DTOs, UI state structs, and component views cleanly.
2. **Protocol-Decoupled Implementation:** Implement UI state, actions, and rendering strictly inside your assigned write frame `W_i` (or delegate attenuated Plane-3 pods via `orca-kernel dispatch-spec`), communicating with backend services exclusively through shared protocol interfaces and asynchronous channels while keeping foreground interaction paths responsive.
3. **Policy Boundary Verification:** Run `orca-kernel radar --repo . --paths <changed_files>` to verify zero layer-inversion imports, Cargo DAG violations, or production panic hazards against `<repo>/.orca/policy.toml`.
4. **Headless Test Oracles & Provenance:** Pass scoped lint and deterministic headless UI test suites (using mock protocol backends rather than live OS windows), then emit stage provenance via `orca-kernel mint-receipt` and `orca-kernel record-event`.

## Progressive Disclosure
- Protocol decoupling checks, targeted `lens` commands, `dispatch-spec`, and headless verification patterns: [UI Decoupling & Testing Reference](references/ui-decoupling-and-testing.md).
