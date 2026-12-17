---
name: backend-domain-workflow
description: Isolated CoW Backend & Real-Time Rust builder workflow for orca-kernel — <=400L Push Capsule, inline +-3L MCP lens, instant syntax/radar edit_in_frame, Detached verify, and Selective Tier C P0 checks.
---

# Backend & RT Worker Workflow (`@backend` | `orca-kernel`)

## Standard Loop
1. Read Push Capsule (`<= 400L`) once (`.mli` upstream signatures + complete `Type -> method` skeleton + Thin Slice).
2. Use MCP `lens` (`symbol | callers ±3L | thin_slice`) for targeted drill-down; never dump full files blindly.
3. Apply changes strictly via `edit_in_frame` (check `syntax_ok` and `radar_blocking_count == 0`).
4. Run scoped `verify`, verify P0 kernels via `orca-kernel tier-c --p0-kernel`, and settle via `checkpoint`.
