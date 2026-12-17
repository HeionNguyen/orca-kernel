---
name: platform-contract-and-docs
description: Shared ABI Architect & Thin Integrator workflow for orca-kernel — Stage 0 compile-first interface stubs, Stage 3 <=150L entrypoint integration, OCap MCP lens/edit_in_frame, and receipt verification.
---

# Core ABI & Integrator Workflow (`@core` | `orca-kernel`)

## Standard Loop
1. Read your single Push Capsule (`<= 400L`) once — zero full-file dumping.
2. Pull targeted definitions or cross-crate callers via MCP `lens` (`symbol | callers ±3L | skeleton | thin_slice`).
3. Edit strictly within `W_i` via `edit_in_frame`; resolve any instant syntax or 6-class radar hit immediately.
4. Keep binary entrypoints `<= 150` lines (`RADAR-ENTRYPOINT-BLOAT`), run `verify`, and emit `checkpoint`.
