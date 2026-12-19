# `orca-kernel` (`v0.3.0`) — SOTA Agentic Orchestration Kernel

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies) implementing all 6 SOTA architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`) across both library APIs and stateful CLI/MCP workflows, plus declarative **Policy-as-Data** (`.orca/policy.toml`) and native Orca Agent bot packs (`bot-packs/`).

## What's New in `v0.3.0` (Phase 1: Separation of Mechanism from Policy — Lampson 1974)
1. **Declarative Policy-as-Data (`WorkspacePolicy` in `.orca/policy.toml` / `.json`):** All repository-specific topology rules (`crate_patterns` / `path_patterns -> (tier_tag, owner_role)`), entrypoint line-budget rules, layer-inversion forbidden import guards, soft context budgets, and required pack rosters live in external declarative policy files — **zero project-specific assumptions hardcoded in the Rust kernel**.
2. **Global `--policy` Auto-Discovery & Generator CLI:** Pass `--policy <path>` (or `ORCA_KERNEL_POLICY`), let repo-scoped commands auto-discover `<repo>/.orca/policy.toml`, inspect the Draft 2020-12 schema via `orca-kernel schema policy --example`, or scaffold a policy with `orca-kernel init-policy --repo <path> --preset <neutral|rust-desktop-audio>`.
3. **Repo-Agnostic Static Radar & Audit Sharder:** `orca-verify` (`radar` & `sharder`) runs generic safety mechanisms (production panic detection, RT lock/alloc/alias hazards, secrets, wildcard drift) parameterized by `RadarPolicy` and `TopologyPolicy` — validated against both `examples/isor-studio.policy.toml` and completely unrelated multi-team repository topologies with zero kernel code changes.
4. **Structural CS/OCap Bot-Pack Validator:** `validate-packs` dynamically discovers any N-bot topology (2, 3, 6, or N roles) and enforces formal axioms — non-mutating `RoleKind` isolation, **Clark-Wilson Separation of Duties** (`Roles(EditInFrame) ∩ Roles(Admit) = ∅`), **Oracle Secrecy** (`Roles(EditInFrame) ∩ Roles(ReadHeldOut) = ∅`), and 100% live CLI subcommand grounding — replacing hardcoded 6-bot roster checks and rigid `40L`/`70L` bans with non-blocking soft advisory telemetry.

## Prior Release (`v0.2.0` — Full 6-Block CLI Activation)
- Stateful global `--ledger`, `--run-id`, `--trace` recording, `mint-receipt`, `record-event`, `compile-contract`, `schema <kind> --example`, direct Markdown/JSON exporters (`project-capsule --out`, `audit-shard --out-dir`, `audit-reduce --out --findings-out`), `lens --mode body|range` + fuzzy suggestions, `serve-mcp` UDS OCap server, and direct CoW/Sandbox CLI (`slot provision|exec|commit|list|cleanup`).

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Validated canonical domain schemas (`WorkspacePolicy` Policy-as-Data, `CapToken`, `ContractIR`, `FrameSpec`, `SymbolNode`, `SemanticDiffSketch`, `PushCapsule`, `InTotoLink`, `AuditShard`, `OtelSpan`, `RunScorecard`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** Persistent CoW shadow slots (macOS APFS `clonefile(2)` / Linux `FICLONE` / fallback) with persisted metadata, external `CARGO_TARGET_DIR` + `sccache`, OS sandbox driver (macOS Seatbelt `/usr/bin/sandbox-exec` SBPL / Linux `bwrap` / Transactional Airlock + `killpg`), 3-phase transactional wave commit |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax 0.0.372`), `cargo metadata` DAG + Kahn waves, single-pass `StackGraphResolver`, Stacked SQLite Fact Store (`base.facts.db` + `overlay.<slot>.db`, B-Tree `< 1 ms` queries), Thin Slicer (PLDI 2007), Salsa Early Cutoff, bounded line-range & body extraction, fuzzy symbol suggestions |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** SQLite WAL ACID ledger, SHA-256 event hash chain, IETF Draft 08 `idempotency_key`, `EXACTLY-ONCE` countdown barriers, OTP 4-Class fault supervision, Meta `Cap-and-Track`, action-hash Human Gates, `< 1s` crash recovery |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler (`C_slice ⊘ C_passed`), Two-Tier Push Capsule Projector |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** Policy-parameterized 0-Token Static Radar, Detached Activity Runner, 4-Tier Stratified Oracles (`Tier A / B / B+ diff-scoped mutation / Selective Tier C Miri·Loom·Kani·Verus`), `in-toto` Link & Chain Verifier (`< 50 ms`), Policy-driven Directed Obligation Audit Sharder (`-U3` + `1` Global Seam), Deterministic Audit Reducer |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Single static binary `orca-kernel` (24 CLI subcommands + `serve-mcp` OCap UDS MCP Server), Policy-as-Data auto-discovery (`--policy`, `init-policy`), 4 Runtime Guard Classes, stateful OTel GenAI Scorecard (`json`/`markdown`), structural CS/OCap bot-pack validator |

## Native Orca Agent Bot Packs (`bot-packs/`)

Aligned with the native Orca Agent directory layout (`~/.orca/bots/<role_id>/`) and dynamically discovered for any N-bot topology:

```text
bot-packs/<role_id>/
├── SOUL.md                      # Persona & core operating principles (non-empty; soft advisory telemetry)
├── role.json                    # OCap least-privilege manifest + skill_slug + live clap CLI surface
└── skills/<skill_slug>/
    └── SKILL.md                 # YAML frontmatter (name + description) & lean protocol
```

## Build, Install & Verify (macOS & Linux)

```bash
# 1. Zero-panic static lint + full test suite (includes APFS clonefile, Seatbelt, v0.2.0 CLI & v0.3.0 Policy-as-Data suites)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Install single static binary (~/.orca/bin/orca-kernel) & native bot packs (~/.orca/bots/)
./scripts/install-orca-kernel.sh

# 3. Scaffold a repo policy & validate installed packs
~/.orca/bin/orca-kernel init-policy --repo . --preset neutral
~/.orca/bin/orca-kernel validate-packs --dir ~/.orca/bots
~/.orca/bin/orca-kernel dag --repo .
```
