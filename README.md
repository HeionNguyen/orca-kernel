# `orca-kernel` (`v0.6.0`) — SOTA Agentic Orchestration Kernel

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies) implementing all 6 SOTA architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`) and the complete 4-phase CS & Systems Engineering architecture: **Policy-as-Data**, **5-Axiom Verification**, **Semantic Token Packaging & Risk-Weighted Audit**, **Closed-Loop AIMD + RFC 6298 RTO**, and **3-Plane Elastic Execution (`dispatch-spec`, `audit-plan`, Shift-Left RFC, Active SRE `calibrate`)**.

## What's New in `v0.6.0` (Phase 4: 3-Plane Elastic Execution, Shift-Left RFC & Active SRE)
1. **Plane-3 Ephemeral CoW Pod Compiler (`orca-kernel dispatch-spec`):** Compiles per-stage or whole-wave (`--wave`) ephemeral pod dispatch specs pairing **strictly attenuated `CapToken`s** (`Cap_pod ⊑ Cap_domain`, zero `Admit`, held-out prefixes denied from both Contract & Policy), **Amdahl Cost-Model `Inline` vs `FanOutPods`**, **RFC 6298 Adaptive RTO timeouts**, **Token-Budgeted Semantic Push Capsules**, and ready-to-run `slot`/`radar`/`mint-receipt`/`barrier settle` commands.
2. **Risk-Weighted Audit Planner & Shift-Left RFC Seam Check (`orca-kernel audit-plan`):**
   - **Shift-Left RFC Mode (`--rfc-contract`):** Audits cross-tier DAG wave ordering, pairwise frame disjointness, shared-tier Assume-Guarantee guarantees, cross-tier `read_footprint` visibility, and policy `held_out_prefixes` isolation **before** parallel domain coding begins.
   - **Risk-Weighted Diff Mode (`--base --head`):** Partitions diffs into Risk-Weighted shards, packs token-budgeted `AuditBatchPlan`s per owner (isolating High-risk shards), and schedules `Inline` vs `FanOutPods` via Amdahl's Law + live AIMD `W(t)`.
3. **Active SRE Closed-Loop Calibration (`orca-kernel calibrate`):** Computes empirical SLOs (`SloStatus`, `p50`/`p95` span latency, `tool_adherence_bps`, `error_rate_bps`, `quota_429_events`) from `kernel.sqlite` + `otel.jsonl`, and with `--apply` feeds calibrated AIMD + RFC 6298 signals directly back into the durable scheduler ledger.

## Prior Releases
- **`v0.5.0` (Phase 3 — Semantic Token Packaging, Risk-Weighted Audit & AIMD/RTO):** Atomic semantic-unit Push Capsules, deterministic `RiskScore(f)` + atomic `-U3` hunk Pull Handles, durable AIMD + RFC 6298 RTO + Amdahl `schedule` & `barrier` CLI.
- **`v0.4.0` (Phase 2 — 5-Axiom Verification & Project-Agnostic Native Bot-Packs):** 5 `CapabilityArchetype`s, 5 formal CS/OCap axioms in `validate-packs`, rewritten project-agnostic `bot-packs/` with Progressive Disclosure `references/*.md`, and dynamic installer.
- **`v0.3.0` (Phase 1 — Separation of Mechanism from Policy):** Declarative `WorkspacePolicy` (`.orca/policy.toml` / `.json`), global `--policy` auto-discovery, `init-policy`, `schema policy --example`, policy-parameterized `radar` & `audit-shard`, and `examples/isor-studio.policy.toml`.
- **`v0.2.0` (Full 6-Block CLI Activation):** Stateful global `--ledger`/`--run-id`/`--trace`, `mint-receipt`, `record-event`, `compile-contract`, `schema`, direct exporters, `lens --mode body|range`, `serve-mcp`, and `slot provision|exec|commit|list|cleanup`.

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Validated canonical domain schemas (`WorkspacePolicy`, `CapabilityArchetype`, `FileRiskProfile`, `AdaptiveRtoState`, `ContractSchedulePlan`, `PodDispatchSpec`, `AuditExecutionPlan`, `RfcSeamReport`, `CalibrationProfile`, `CapToken`, `ContractIR`, `PushCapsule`, `InTotoLink`, `AuditShard`, `OtelSpan`, `RunScorecard`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** Persistent CoW shadow slots (macOS APFS `clonefile(2)` / Linux `FICLONE` / fallback) with persisted metadata, external `CARGO_TARGET_DIR` + `sccache`, OS sandbox driver (macOS Seatbelt `/usr/bin/sandbox-exec` SBPL / Linux `bwrap` / Transactional Airlock + `killpg`), 3-phase transactional wave commit |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax 0.0.372`), `cargo metadata` DAG + Kahn waves, single-pass `StackGraphResolver`, Stacked SQLite Fact Store (`base.facts.db` + `overlay.<slot>.db`, B-Tree `< 1 ms` queries), Thin Slicer (PLDI 2007), Salsa Early Cutoff, bounded line-range & body extraction, fuzzy symbol suggestions |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** SQLite WAL ACID ledger, SHA-256 event hash chain, IETF Draft 08 `idempotency_key`, `EXACTLY-ONCE` countdown barriers, OTP 4-Class fault supervision, Closed-Loop AIMD Concurrency + RFC 6298 Adaptive RTO + Amdahl Cost-Model scheduler, action-hash Human Gates, `< 1s` crash recovery |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler (`C_slice ⊘ C_passed`), Token-Budget & Semantic-Unit Push Capsule Projector, Plane-3 Ephemeral Pod `dispatch-spec` compiler (`Cap_pod ⊑ Cap_domain`) |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** Policy-parameterized 0-Token Static Radar, Detached Activity Runner, 4-Tier Stratified Oracles (`Tier A / B / B+ diff-scoped mutation / Selective Tier C Miri·Loom·Kani·Verus`), `in-toto` Link & Chain Verifier (`< 50 ms`), Risk-Weighted Atomic-Hunk Audit Sharder, Risk-Weighted `audit-plan` & Shift-Left RFC Seam Checker, Deterministic Audit Reducer |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Single static binary `orca-kernel` (29 CLI subcommands + `serve-mcp` OCap UDS MCP Server), Policy-as-Data auto-discovery (`--policy`, `init-policy`), 3-Plane Elastic CLI (`schedule`, `barrier`, `dispatch-spec`, `audit-plan`, `calibrate`), 4 Runtime Guard Classes, stateful OTel GenAI Scorecard, 5-Axiom CS/OCap bot-pack verifier |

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
