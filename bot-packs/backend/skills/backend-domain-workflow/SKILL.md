---
name: backend-domain-workflow
description: Isolated CoW Backend & Real-Time Rust builder workflow for orca-kernel v0.2.0 — <=400L Push Capsule, lens body|range|callers, comma/multi-path radar, Selective Tier C P0 checks, and CoW slot execution.
---

# Backend & RT Worker Workflow (`@backend` | `orca-kernel v0.2.0`)

## Standard Loop
1. Read Push Capsule (`<= 400L`) once (`.mli` upstream signatures + complete `Type -> method` skeleton + Thin Slice).
2. Use `orca-kernel lens` (`--mode symbol|callers|body|range|thin_slice`) for targeted drill-down and full method bodies (`--mode body` or `--mode range --query path:start-end`) instead of blind raw `read_file` dumps.
3. Apply changes strictly inside `W_i` (via MCP `edit_in_frame` when `serve-mcp` is active, or surgical edits inside your isolated CoW slot / worktree).
4. Run `orca-kernel radar --repo . --paths <f1,f2,...>` (`0` P0/P1 blocking), verify P0 kernels via `orca-kernel tier-c --p0-kernel`, pass scoped `cargo clippy`/`cargo test`, and mint receipt / record stage telemetry.
