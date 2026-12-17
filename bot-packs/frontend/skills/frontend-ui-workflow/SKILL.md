---
name: frontend-ui-workflow
description: Isolated CoW GPUI / UI builder workflow for orca-kernel — <=400L Push Capsule, inline +-3L MCP lens, layer-purity radar enforcement, and headless UI verification.
---

# Frontend UI Worker Workflow (`@frontend` | `orca-kernel`)

## Standard Loop
1. Read Push Capsule (`<= 400L`) once (`.mli` protocol signatures + UI target skeleton + Thin Slice).
2. Pull component definitions and callers via MCP `lens` (`symbol | callers ±3L | skeleton`).
3. Edit strictly inside `W_i` via `edit_in_frame` (`syntax_ok == true`, `radar_blocking_count == 0`).
4. Run headless tests via `verify` and settle cleanly with `checkpoint`.
