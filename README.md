# `orca-kernel` — SOTA Agentic Orchestration Kernel (`M0–M3 Complete`)

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies) implementing the complete 6-Block SOTA architecture (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`) plus 6 native Orca Agent bot packs (`bot-packs/`).

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Validated canonical domain schemas (`CapToken`, `ContractIR`, `FrameSpec`, `SymbolNode`, `SemanticDiffSketch`, `PushCapsule <= 400L`, `InTotoLink`, `AuditShard <= 1,800L`, `OtelSpan`, `RunScorecard`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** Persistent CoW shadow slots (macOS APFS `clonefile(2)` / Linux `FICLONE` / fallback), external `CARGO_TARGET_DIR` + `sccache`, OS sandbox driver (macOS Seatbelt `/usr/bin/sandbox-exec` SBPL / Linux `bwrap` / Transactional Airlock + `killpg`), 3-phase transactional wave commit |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax 0.0.372`), `cargo metadata` DAG + Kahn waves, single-pass `StackGraphResolver`, Stacked SQLite Fact Store (`base.facts.db` + `overlay.<slot>.db`, B-Tree `< 1 ms` queries), Thin Slicer (PLDI 2007), Salsa Early Cutoff, Glean `SemanticDiffSketch` |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** SQLite WAL ACID ledger, SHA-256 event hash chain, IETF Draft 08 `idempotency_key`, `EXACTLY-ONCE` countdown barriers, OTP 4-Class fault supervision, Meta `Cap-and-Track`, action-hash Human Gates, `< 1s` crash recovery |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler (`C_slice ⊘ C_passed`), Two-Tier Push Capsule Projector (`<= 400L`) |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** 6-Class 0-Token Static Radar, Detached Activity Runner, 4-Tier Stratified Oracles (`Tier A / B / B+ diff-scoped mutation / Selective Tier C Miri·Loom·Kani·Verus`), `in-toto` Link & Chain Verifier (`< 50 ms`), Directed Obligation Audit Sharder (`<= 1,800L`, `-U3`, `1` Global Seam), Deterministic Audit Reducer |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Single static binary `orca-kernel`, Per-Task OCap Unix Domain Socket MCP Server (`rmcp`, 5 focused tools with inline `±3L` `lens` + `< 5 ms` `edit_in_frame` syntax/radar feedback), 4 Runtime Guard Classes, OTel GenAI Scorecard (`json`/`markdown`), exhaustive native Orca 6-Bot-Pack validator |

## Native Orca Agent Bot Packs (`bot-packs/`)

Aligned with the native Orca Agent directory layout (`~/.orca/bots/<role_id>/`):

```text
bot-packs/<role_id>/
├── SOUL.md                      # Persona & core operating principles (1..=40 lines)
├── role.json                    # OCap least-privilege manifest + skill_slug + live clap CLI surface
└── skills/<skill_slug>/
    └── SKILL.md                 # YAML frontmatter (name + description) & lean protocol (1..=70 lines)
```

| Role ID | Handle | Native `skill_slug` | Primary Responsibility |
| :--- | :--- | :--- | :--- |
| `lead` | `@lead` | `task-and-program-orchestration` | DAG compilation, wave dispatch, `EXACTLY-ONCE` barrier orchestration, scorecard |
| `core` | `@core` | `platform-contract-and-docs` | Tier-0 shared schemas, protocol DTOs, traits, architecture docs |
| `backend` | `@backend` | `backend-domain-workflow` | Tier-1/2 backend, audio/DSP, runtime, database, CLI crates |
| `frontend` | `@frontend` | `frontend-ui-workflow` | Desktop/GPUI UI crates communicating strictly via protocol layer |
| `audit` | `@audit` | `independent-topology-audit` | Read-only directed audit shards (`<= 1,800L`) + `in-toto` chain verification |
| `ops` | `@ops` | `workspace-lifecycle-ops` | Persistent CoW slot maintenance, `sccache`, stale process/socket hygiene |

*(Legacy `workers/` sub-skills have been retired; all frame enforcement, OCap scoping, and workflow gates run natively inside the Rust kernel.)*

## Build, Install & Verify (macOS & Linux)

```bash
# 1. Zero-panic static lint + full test suite (includes APFS clonefile & Seatbelt tests on macOS)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Install single static binary (~/.orca/bin/orca-kernel) & 6 native bot packs (~/.orca/bots/)
./scripts/install-orca-kernel.sh

# 3. Validate installed packs & workspace DAG
~/.orca/bin/orca-kernel validate-packs --dir ~/.orca/bots
~/.orca/bin/orca-kernel dag --repo .
```
