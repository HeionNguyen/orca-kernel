---
name: platform-contract-and-docs
description: Core ABI, protocol DTO, and workspace integrator workflow for orca-kernel v0.2.0 — <=400L Push Capsule, lens body|range|callers, comma/multi-path radar, thin entrypoint enforcement, and in-toto receipts.
---

# Core ABI & Integrator Workflow (`@core` | `orca-kernel v0.2.0`)

## Standard Loop
1. Read Push Capsule (`<= 400L`) once and inspect target definitions via `orca-kernel lens --mode symbol|body|range|callers`.
2. Enforce strict shared-crate boundaries (`#[serde(try_from = "Raw...")]` DTO invariants, zero UI/audio deps in protocol, thin entrypoint `main.rs <= 150L`).
3. Run `orca-kernel radar --repo . --paths <f1,f2,...>` (`0` P0/P1 findings), full workspace gates (`clippy -D warnings`, `cargo test --workspace --locked`, release check), and mint receipt / record task outcome.
