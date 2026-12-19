# `orca-kernel` (`v0.5.0`) — SOTA Agentic Orchestration Kernel

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies) implementing all 6 SOTA architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`), declarative **Policy-as-Data** (`.orca/policy.toml`), **5-Axiom CS/OCap Verification**, **Semantic Token Packaging & Risk-Weighted Audit**, **Closed-Loop AIMD + RFC 6298 Adaptive RTO**, and project-agnostic **Native Orca Agent Bot Packs** (`bot-packs/`).

## What's New in `v0.5.0` (Phase 3: Semantic Packaging, Risk-Weighted Audit & Closed-Loop AIMD/RTO Control)
1. **Token-Budget & Atomic Semantic-Unit Push Capsules (`orca-contract`):** Replaces blind syntactic line clamping with proportional token budgets (`α · model_context_tokens` from `BudgetPolicy`) + atomic semantic packaging (`.mli` crates, per-file AST skeletons, PLDI 2007 Thin Slices). Overflowing units fold cleanly into 1-line `orca-kernel lens` Pull Handles (`elided_semantic_units`) with zero mid-function slicing.
2. **Risk-Weighted Audit Scoring & Atomic Hunk Packaging (`orca-verify`):** Computes deterministic `RiskScore(f)` (`unsafe`/FFI, RT/concurrency, cross-tier seam, fan-in callers, API delta), sorts high-risk files and shards first (`RiskTier::High` receives `+25%` token headroom), packs `-U3` hunks atomically with `lens --mode range` Pull Handles on overflow, and exports `risk_score`, `risk_tier`, `estimated_tokens`, `token_budget`, and `elided_units` in `summary.json`.
3. **Closed-Loop AIMD Concurrency + RFC 6298 Adaptive RTO + Amdahl Cost-Model Scheduler (`orca-engine` & CLI):**
   - `orca-kernel schedule status|feedback|plan`: persists hardware-aware AIMD concurrency window `W(t)` (`+1` clean wave, `× 0.5` on `quota_429`/`congestion`) and exact RFC 6298 `SRTT`/`RTTVAR`/`RTO` estimates in `kernel.sqlite`, and generates Amdahl Cost-Model wave plans (`Inline` vs `FanOutPods`).
   - `orca-kernel barrier create|settle|status`: exposes `EXACTLY-ONCE` SQLite WAL countdown barriers with IETF Draft 08 idempotency directly to the Control Plane and Domain Supervisors.

## Prior Releases
- **`v0.4.0` (Phase 2 — 5-Axiom Verification & Project-Agnostic Native Bot-Packs):** 5 `CapabilityArchetype`s, 5 formal CS/OCap axioms in `validate-packs`, rewritten project-agnostic `bot-packs/` with Progressive Disclosure `references/*.md`, and dynamic installer.
- **`v0.3.0` (Phase 1 — Separation of Mechanism from Policy):** Declarative `WorkspacePolicy` (`.orca/policy.toml` / `.json`), global `--policy` auto-discovery, `init-policy`, `schema policy --example`, policy-parameterized `radar` & `audit-shard`, and `examples/isor-studio.policy.toml`.
- **`v0.2.0` (Full 6-Block CLI Activation):** Stateful global `--ledger`/`--run-id`/`--trace`, `mint-receipt`, `record-event`, `compile-contract`, `schema`, direct exporters, `lens --mode body|range`, `serve-mcp`, and `slot provision|exec|commit|list|cleanup`.

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Validated canonical domain schemas (`WorkspacePolicy`, `CapabilityArchetype`, `FileRiskProfile`, `AdaptiveRtoState`, `ContractSchedulePlan`, `CapToken`, `ContractIR`, `FrameSpec`, `SymbolNode`, `SemanticDiffSketch`, `PushCapsule`, `InTotoLink`, `AuditShard`, `OtelSpan`, `RunScorecard`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** Persistent CoW shadow slots (macOS APFS `clonefile(2)` / Linux `FICLONE` / fallback) with persisted metadata, external `CARGO_TARGET_DIR` + `sccache`, OS sandbox driver (macOS Seatbelt `/usr/bin/sandbox-exec` SBPL / Linux `bwrap` / Transactional Airlock + `killpg`), 3-phase transactional wave commit |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax 0.0.372`), `cargo metadata` DAG + Kahn waves, single-pass `StackGraphResolver`, Stacked SQLite Fact Store (`base.facts.db` + `overlay.<slot>.db`, B-Tree `< 1 ms` queries), Thin Slicer (PLDI 2007), Salsa Early Cutoff, bounded line-range & body extraction, fuzzy symbol suggestions |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** SQLite WAL ACID ledger, SHA-256 event hash chain, IETF Draft 08 `idempotency_key`, `EXACTLY-ONCE` countdown barriers, OTP 4-Class fault supervision, Closed-Loop AIMD Concurrency + RFC 6298 Adaptive RTO + Amdahl Cost-Model scheduler, action-hash Human Gates, `< 1s` crash recovery |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler (`C_slice ⊘ C_passed`), Token-Budget & Semantic-Unit Push Capsule Projector |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** Policy-parameterized 0-Token Static Radar, Detached Activity Runner, 4-Tier Stratified Oracles (`Tier A / B / B+ diff-scoped mutation / Selective Tier C Miri·Loom·Kani·Verus`), `in-toto` Link & Chain Verifier (`< 50 ms`), Risk-Weighted Atomic-Hunk Audit Sharder (`-U3` + `1` Global Seam), Deterministic Audit Reducer |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Single static binary `orca-kernel` (26 CLI subcommands + `serve-mcp` OCap UDS MCP Server), Policy-as-Data auto-discovery (`--policy`, `init-policy`), Closed-Loop `schedule` & `barrier` CLI, 4 Runtime Guard Classes, stateful OTel GenAI Scorecard, 5-Axiom CS/OCap bot-pack verifier |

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
