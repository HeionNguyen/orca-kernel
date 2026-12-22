# `orca-kernel` (`v0.7.0`) — Rust-First SOTA Agentic Orchestration Kernel

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies) implementing all 6 SOTA architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`), **Compiler-Grade Rust-First CST & Cargo DAG Verification**, **4-Quadrant Policy Triangulation & Drift Lock**, **Zero-Boilerplate Mealy Run Controller**, **Local-First Git & GitHub Delivery Saga**, **3-Tier Lease-Based Garbage Collector**, and **Orthogonal Bounded Closed-Loop Goal Supervisor**.

## What's New in `v0.7.0` (4-Phase Rust-First Autonomous Control Plane)
1. **Phase 1 — Rust-First Purification, `ra_ap_syntax` CST Radar & Cargo DAG Boundary Verifier:** Purged all residual project-specific strings from Tier-0 crates, upgraded `radar` to lossless `ra_ap_syntax` CST traversal (zero false positives in strings/comments/`#[cfg(test)]`) + $O(|E|)$ `Cargo.toml` DAG `cargo_boundaries` enforcement (`forbidden_crates` & `forbidden_tiers`), and modularized the CLI behind a 10-line `main.rs`.
2. **Phase 2 — 4-Quadrant Policy Triangulation & Continuous Drift Lock (`orca-kernel policy`):** `extract-facts` (`cargo metadata`, `[workspace.lints]`, entrypoints, normative docs, git remotes), TCB `reconcile` (`Q1 Verified`, `Q2a PlannedGuard`, `Q2b LegacyDebt`, `Q3 UncoveredReality`, `Q4 HardConflict`), and cryptographic `.orca/policy.lock` + `policy check` drift gate.
3. **Phase 3 — Zero-Boilerplate Mealy Driver (`run`), GitHub Delivery Saga (`deliver`) & 3-Tier Lease GC (`gc`):** Durable SQLite `run_fsm` enforcing Shift-Left transitions and outputting next valid commands; Local-First Conventional Commits with Crypto Trailers + PR Verification Dossier + Axiom 3 Human-Gated idempotent `gh` PR upsert + External CI Oracle; 3-tier Lease GC (`safe`, `retention`, `destructive`) preserving warm Cargo caches & audit ledger.
4. **Phase 4 — Orthogonal Bounded Goal Supervisor (`orca-kernel goal`):** Opt-in multi-milestone supervisor strictly decoupled from `[delivery]` merge authority, featuring Lexicographic Lyapunov Progress $V(r)$, Oscillation Signature Hash $H(r)$ Circuit Breaker, Resource Envelope (`max_wall_clock_mins`, `max_token_budget`, `max_rounds_per_milestone`), Stacked Branches across milestones, and Cross-Milestone Context Compaction.

## Prior Releases
- **`v0.6.0`:** 3-Plane Elastic Execution (`dispatch-spec` with `Cap_pod ⊑ Cap_domain`, Risk-Weighted `audit-plan`, Shift-Left RFC Seam Check, Active SRE `calibrate --apply`).
- **`v0.5.0`:** Semantic Token Push Capsules, Risk-Weighted Hunk Pull Handles, durable AIMD + RFC 6298 RTO + Amdahl `schedule` & `barrier` CLI.
- **`v0.4.0`:** 5 `CapabilityArchetype`s, 5 formal CS/OCap axioms in `validate-packs`, project-agnostic `bot-packs/` with Progressive Disclosure `references/*.md`.
- **`v0.3.0`:** Separation of Mechanism from Policy (`.orca/policy.toml` / `.json`), global `--policy` auto-discovery.
- **`v0.2.0`:** Stateful `--ledger`/`--run-id`/`--trace`, `mint-receipt`, `compile-contract`, `serve-mcp`, and `slot` CoW sandbox CLI.

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Validated canonical schemas (`WorkspacePolicy` v2, `CargoBoundaryRule`, `RustWorkspaceFacts`, `PolicyReconcileReport`, `PolicyLockfile`, `RunFsmRecord`, `DeliverySagaRecord`, `GcReport`, `GoalRunRecord`, `LyapunovVector`, `CapToken`, `ContractIR`, `PushCapsule`, `InTotoLink`, `AuditShard`, `OtelSpan`, `RunScorecard`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** Persistent CoW shadow slots (APFS `clonefile(2)` / Linux `FICLONE` / fallback), external `CARGO_TARGET_DIR` + `sccache`, OS sandbox driver (Seatbelt SBPL / `bwrap` / Transactional Airlock + `killpg`), 3-phase wave commit, Local-First Git & Idempotent GitHub Delivery Adapter (`git_delivery`), 3-Tier Lease GC (`gc`) |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax 0.0.372`), `cargo metadata` DAG (internal + external deps & targets), deterministic `RustWorkspaceFacts` extractor (`policy_facts`), `StackGraphResolver`, Stacked SQLite Fact Store, Thin Slicer, Salsa Early Cutoff |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** SQLite WAL ACID ledger, SHA-256 hash chain, `EXACTLY-ONCE` barriers, OTP 4-Class fault supervision, AIMD + RFC 6298 RTO + Amdahl scheduler, durable `RunFsm`, `slot_leases`, `delivery_sagas`, `human_gates`, and Bounded `GoalSupervisor` (Lyapunov + Oscillation Circuit Breaker) |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler, Token-Budget Push Capsule Projector, Plane-3 Ephemeral Pod `dispatch-spec` compiler |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** `ra_ap_syntax` CST Static Radar + Cargo DAG Boundary Verifier, TCB 4-Quadrant Policy Reconciler & Drift Lock, Detached Activity Runner, 4-Tier Oracles, `in-toto` Chain Verifier, Risk-Weighted Audit Sharder & `audit-plan` + Shift-Left RFC Seam Checker |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Thin 10-line `main.rs` + modular orthogonal CLI (`policy`, `run`, `goal`, `deliver`, `gc`, `schedule`, `barrier`, `slot`, `serve-mcp`, `validate-packs`, etc.), 4 Runtime Guard Classes, OTel GenAI Scorecard & Active SRE `calibrate`, 5-Axiom CS/OCap verifier |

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
