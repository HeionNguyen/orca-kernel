# `orca-kernel` (`v0.2.0`) — SOTA Agentic Orchestration Kernel

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies) implementing all 6 SOTA architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`) across both library APIs and stateful CLI/MCP workflows, plus 6 native Orca Agent bot packs (`bot-packs/`).

## What's New in `v0.2.0` (Full 6-Block CLI Activation)
1. **Stateful CLI Ledger, OTel Trace & `in-toto` Supply Chain:** Global `--ledger`, `--run-id`, `--trace` flags (plus `ORCA_KERNEL_LEDGER` / `ORCA_KERNEL_RUN_ID` / `ORCA_KERNEL_TRACE` env vars) automatically record SHA-256 hash-chained events and OpenTelemetry GenAI spans on every subcommand, paired with `orca-kernel mint-receipt` and `orca-kernel record-event` so `scorecard` and `verify-chain` work end-to-end from standalone CLI workflows.
2. **Zero-Guessing Contract & Schema Generation:** `orca-kernel compile-contract` generates validated, DAG-ordered, pairwise-disjoint `ContractIR` JSON directly from `cargo metadata`; `orca-kernel schema <kind> --example` prints Draft 2020-12 JSON Schemas + copy-ready examples (`contract`, `verdicts`, `findings`, `receipts`, `assurance-receipt`, `role`).
3. **Direct Markdown & Summary File Exporters:** `project-capsule --out <file.md>`, `quotient-fix --out <file.json>`, `audit-shard --out-dir <dir>` (writes `<shard_id>.md`, `shards.json`, `summary.json`), and `audit-reduce --out <review.json> --findings-out <findings.json>` eliminate ad-hoc `python3` glue scripts.
4. **Precision Edit Context & Live OCap MCP Server:** `lens --mode body` (full symbol body with line numbers), `lens --mode range --query path:start-end` (bounded slice), graceful fuzzy `suggestions` on symbol misses (no hard exit 1), and `orca-kernel serve-mcp` exposing the 5 OCap MCP tools over Unix Domain Sockets.
5. **CLI Ergonomics Hardening:** `radar --paths` accepts comma-separated, space-separated, or repeated flags; `audit-reduce` gates `in-toto` chain checks strictly when `--receipts` is supplied.
6. **Direct CoW & Sandbox CLI (`T-CoW`):** `orca-kernel slot provision|exec|commit|list|cleanup` exposes APFS `clonefile(2)` / Linux `FICLONE` shadow slots, macOS Seatbelt / Linux `bwrap` confinement, and 3-phase transactional wave commits directly from the CLI.

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Validated canonical domain schemas (`CapToken`, `ContractIR`, `FrameSpec`, `SymbolNode`, `SemanticDiffSketch`, `PushCapsule <= 400L`, `InTotoLink`, `AuditShard <= 1,800L`, `OtelSpan`, `RunScorecard`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** Persistent CoW shadow slots (macOS APFS `clonefile(2)` / Linux `FICLONE` / fallback) with persisted metadata, external `CARGO_TARGET_DIR` + `sccache`, OS sandbox driver (macOS Seatbelt `/usr/bin/sandbox-exec` SBPL / Linux `bwrap` / Transactional Airlock + `killpg`), 3-phase transactional wave commit |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax 0.0.372`), `cargo metadata` DAG + Kahn waves, single-pass `StackGraphResolver`, Stacked SQLite Fact Store (`base.facts.db` + `overlay.<slot>.db`, B-Tree `< 1 ms` queries), Thin Slicer (PLDI 2007), Salsa Early Cutoff, bounded line-range & body extraction, fuzzy symbol suggestions |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** SQLite WAL ACID ledger, SHA-256 event hash chain, IETF Draft 08 `idempotency_key`, `EXACTLY-ONCE` countdown barriers, OTP 4-Class fault supervision, Meta `Cap-and-Track`, action-hash Human Gates, `< 1s` crash recovery |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler (`C_slice ⊘ C_passed`), Two-Tier Push Capsule Projector (`<= 400L`) |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** 6-Class 0-Token Static Radar, Detached Activity Runner, 4-Tier Stratified Oracles (`Tier A / B / B+ diff-scoped mutation / Selective Tier C Miri·Loom·Kani·Verus`), `in-toto` Link & Chain Verifier (`< 50 ms`), Directed Obligation Audit Sharder (`<= 1,800L`, `-U3`, `1` Global Seam), Deterministic Audit Reducer |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Single static binary `orca-kernel` (23 CLI subcommands + `serve-mcp` OCap UDS MCP Server), 4 Runtime Guard Classes, stateful OTel GenAI Scorecard (`json`/`markdown`), exhaustive native Orca 6-Bot-Pack validator |

## Native Orca Agent Bot Packs (`bot-packs/`)

Aligned with the native Orca Agent directory layout (`~/.orca/bots/<role_id>/`):

```text
bot-packs/<role_id>/
├── SOUL.md                      # Persona & core operating principles (1..=40 lines)
├── role.json                    # OCap least-privilege manifest + skill_slug + live clap CLI surface
└── skills/<skill_slug>/
    └── SKILL.md                 # YAML frontmatter (name + description) & lean protocol (1..=70 lines)
```

## Build, Install & Verify (macOS & Linux)

```bash
# 1. Zero-panic static lint + full test suite (includes APFS clonefile, Seatbelt, and v0.2.0 E2E CLI tests)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Install single static binary (~/.orca/bin/orca-kernel) & 6 native bot packs (~/.orca/bots/)
./scripts/install-orca-kernel.sh

# 3. Validate installed packs & workspace DAG
~/.orca/bin/orca-kernel validate-packs --dir ~/.orca/bots
~/.orca/bin/orca-kernel dag --repo .
```
