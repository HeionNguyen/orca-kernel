---
name: frontend-ui-workflow
description: Isolated CoW Desktop/GPUI UI worker workflow for orca-kernel v0.2.0 — <=400L Push Capsule, lens body|range|callers, multi-path radar, protocol-only boundaries, and headless UI tests.
---

# Frontend / GPUI Worker Workflow (`@frontend` | `orca-kernel v0.2.0`)

## Standard Loop
1. Read Push Capsule (`<= 400L`) once and use `orca-kernel lens --mode symbol|body|range|callers` instead of dumping full files.
2. Communicate with backend exclusively via protocol DTOs/traits (`0` backend crate imports, `0` foreground blocking I/O, `0` 120Hz `cx.notify()`, floating native windows only).
3. Run `orca-kernel radar --repo . --paths <f1,f2,...>` (`0` P0/P1 findings), pass scoped `clippy -D warnings` + headless `#[gpui::test]` suites, and mint receipt / record stage telemetry.
