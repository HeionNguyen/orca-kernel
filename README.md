# `orca-kernel` (`v0.4.0`) — SOTA Agentic Orchestration Kernel

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies) implementing all 6 SOTA architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`), declarative **Policy-as-Data** (`.orca/policy.toml`), **5-Axiom CS/OCap Verification**, and project-agnostic **Intent-Driven Native Orca Agent Bot Packs** (`bot-packs/`).

## What's New in `v0.4.0` (Phase 2: 5-Axiom Verification & Project-Agnostic Native Bot-Packs)
1. **5 Abstract Capability Archetypes (`CapabilityArchetype`):** Decouples kernel capability mechanics (`controller`, `contract_steward`, `domain_executor`, `adversarial_verifier`, `reliability_steward`) from arbitrary repository bot rosters.
2. **5 Formal CS & OCap Axioms in `validate-packs`:** Mechanically verifies every dynamically discovered N-bot directory against:
   - **Axiom 1 — Clark-Wilson Separation of Duties:** `Roles(EditInFrame) ∩ Roles(Admit) = ∅` and non-mutating archetypes hold zero write tools.
   - **Axiom 2 — Oracle Secrecy (Bell-LaPadula):** `Roles(EditInFrame) ∩ Roles(ReadHeldOut) = ∅`.
   - **Axiom 3 — Irreversible Effect Gating:** Every pack declaring `irreversible_effects` MUST set `requires_human_gate = true`.
   - **Axiom 4 — Separation Logic Domain Tier Disjointness:** Peer `DomainExecutor` packs MUST claim pairwise-disjoint `tier_tags`.
   - **Axiom 5 — Surface & Progressive Disclosure Completeness:** 100% of declared `cli_subcommands` exist on the live CLI surface and 100% of `(references/*.md)` links in `SKILL.md` resolve to non-empty files.
3. **100% Project-Agnostic, Intent-Driven Native Bot-Packs + Progressive Disclosure:** All 6 default packs (`lead`, `core`, `backend`, `frontend`, `audit`, `ops`) are rewritten with pure positive capability framing (zero project-specific leaks, zero hardcoded capsule line constants in `role.json`, zero prose deny-lists) plus on-demand `skills/<skill_slug>/references/*.md` manuals.
4. **Dynamic Installer (`scripts/install-orca-kernel.sh`):** Discovers and installs any valid bot-pack roster dynamically with zero hardcoded bot names.

## Prior Releases
- **`v0.3.0` (Phase 1 — Separation of Mechanism from Policy):** Declarative `WorkspacePolicy` (`.orca/policy.toml` / `.json`), global `--policy` auto-discovery, `init-policy`, `schema policy --example`, policy-parameterized `radar` & `audit-shard`, and `examples/isor-studio.policy.toml`.
- **`v0.2.0` (Full 6-Block CLI Activation):** Stateful global `--ledger`/`--run-id`/`--trace`, `mint-receipt`, `record-event`, `compile-contract`, `schema`, direct exporters (`project-capsule --out`, `audit-shard --out-dir`, `audit-reduce --out --findings-out`), `lens --mode body|range`, `serve-mcp`, and `slot provision|exec|commit|list|cleanup`.

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Validated canonical domain schemas (`WorkspacePolicy`, `CapabilityArchetype`, `CapToken`, `ContractIR`, `FrameSpec`, `SymbolNode`, `SemanticDiffSketch`, `PushCapsule`, `InTotoLink`, `AuditShard`, `OtelSpan`, `RunScorecard`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** Persistent CoW shadow slots (macOS APFS `clonefile(2)` / Linux `FICLONE` / fallback) with persisted metadata, external `CARGO_TARGET_DIR` + `sccache`, OS sandbox driver (macOS Seatbelt `/usr/bin/sandbox-exec` SBPL / Linux `bwrap` / Transactional Airlock + `killpg`), 3-phase transactional wave commit |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax 0.0.372`), `cargo metadata` DAG + Kahn waves, single-pass `StackGraphResolver`, Stacked SQLite Fact Store (`base.facts.db` + `overlay.<slot>.db`, B-Tree `< 1 ms` queries), Thin Slicer (PLDI 2007), Salsa Early Cutoff, bounded line-range & body extraction, fuzzy symbol suggestions |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** SQLite WAL ACID ledger, SHA-256 event hash chain, IETF Draft 08 `idempotency_key`, `EXACTLY-ONCE` countdown barriers, OTP 4-Class fault supervision, Meta `Cap-and-Track`, action-hash Human Gates, `< 1s` crash recovery |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler (`C_slice ⊘ C_passed`), Two-Tier Push Capsule Projector |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** Policy-parameterized 0-Token Static Radar, Detached Activity Runner, 4-Tier Stratified Oracles (`Tier A / B / B+ diff-scoped mutation / Selective Tier C Miri·Loom·Kani·Verus`), `in-toto` Link & Chain Verifier (`< 50 ms`), Policy-driven Directed Obligation Audit Sharder (`-U3` + `1` Global Seam), Deterministic Audit Reducer |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Single static binary `orca-kernel` (24 CLI subcommands + `serve-mcp` OCap UDS MCP Server), Policy-as-Data auto-discovery (`--policy`, `init-policy`), 4 Runtime Guard Classes, stateful OTel GenAI Scorecard (`json`/`markdown`), 5-Axiom CS/OCap bot-pack verifier |

## Native Orca Agent Bot Packs (`bot-packs/`)

Aligned with the native Orca Agent directory layout (`~/.orca/bots/<role_id>/`), dynamically discovered for any N-bot topology, and 100% project-agnostic:

```text
bot-packs/<role_id>/
├── SOUL.md                      # Intent-driven mission, mental model & quality bar (zero deny-lists)
├── role.json                    # CapabilityArchetype + positive OCap grants + irreversible_effects
└── skills/<skill_slug>/
    ├── SKILL.md                 # YAML frontmatter + decision loop & postconditions (policy-driven)
    └── references/*.md          # Progressive Disclosure runbooks verified by Axiom 5
```

## Build, Install & Verify (macOS & Linux)

```bash
# 1. Zero-panic static lint + full test suite (M0-M3, APFS/Seatbelt, v0.2.0 CLI, v0.3.0 Policy, v0.4.0 5-Axiom suites)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Install single static binary (~/.orca/bin/orca-kernel) & native bot packs (~/.orca/bots/)
./scripts/install-orca-kernel.sh

# 3. Scaffold a repo policy & verify 5 formal CS/OCap axioms on installed packs
~/.orca/bin/orca-kernel init-policy --repo . --preset neutral
~/.orca/bin/orca-kernel validate-packs --dir ~/.orca/bots
~/.orca/bin/orca-kernel dag --repo .
```
