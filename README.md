# `orca-kernel` (`v0.7.0`) — Rust-First SOTA Agentic Orchestration Kernel

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies) implementing all 6 architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`), **Compiler-Grade Rust-First CST & Cargo DAG Verification**, **4-Quadrant Policy Triangulation & Drift Lock**, **Zero-Boilerplate Mealy Run Controller**, **Local-First Git & GitHub Delivery Saga**, **3-Tier Lease-Based Garbage Collector**, and **Orthogonal Bounded Closed-Loop Goal Supervisor**.

## Core Capabilities
1. **Rust-First Purification, `ra_ap_syntax` CST Radar & Cargo DAG Boundary Verifier:** 100% project-agnostic mechanism parameterized strictly via `.orca/policy.toml` (`schema_version = 2`), lossless `ra_ap_syntax` CST traversal (zero false positives in strings/comments/`#[cfg(test)]`), $O(|E|)$ `Cargo.toml` DAG `cargo_boundaries` enforcement (`forbidden_crates` & `forbidden_tiers`), and clean `.orca/state/` runtime state layout.
2. **4-Quadrant Policy Triangulation & Continuous Drift Lock (`orca-kernel policy`):** `policy init`, `policy extract-facts` (`cargo metadata`, `[workspace.lints]`, entrypoints, normative docs, git remotes), TCB `policy reconcile` (`Q1 Verified`, `Q2a PlannedGuard`, `Q2b LegacyDebt`, `Q3 UncoveredReality`, `Q4 HardConflict`), and cryptographic `.orca/policy.lock` + `policy check` drift gate.
3. **3-Plane Elastic Execution & Closed-Loop Telemetry:** Durable AIMD + RFC 6298 RTO + Amdahl `schedule`, `EXACTLY-ONCE` `barrier`, attenuated Plane-3 `dispatch-spec` (`Cap_pod ⊑ Cap_domain`), Shift-Left RFC & Risk-Weighted `audit-plan`, MCP `lens` full parity (`symbol|body|range|callers|skeleton|thin_slice`), and Active SRE `calibrate --apply`.
4. **Zero-Boilerplate Mealy Driver (`run`), GitHub Delivery Saga (`deliver`) & 3-Tier Lease GC (`gc`):** Durable SQLite `run_fsm` enforcing Shift-Left transitions and emitting next valid commands; Local-First Conventional Commits with Crypto Trailers + PR Verification Dossier + Axiom 3 Human-Gated idempotent `gh` PR upsert + External CI Oracle; 3-tier Lease GC (`safe`, `retention`, `destructive`) preserving warm Cargo caches & audit ledger.
5. **Orthogonal Bounded Goal Supervisor (`orca-kernel goal`):** Opt-in multi-milestone supervisor strictly decoupled from `[delivery]` merge authority, featuring Lexicographic Lyapunov Progress $V(r)$, Oscillation Signature Hash $H(r)$ Circuit Breaker, Resource Envelope (`max_wall_clock_mins`, `max_token_budget`, `max_rounds_per_milestone`), Stacked Branches across milestones, and Cross-Milestone Context Compaction.

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Validated canonical schemas (`policy/` v2 TOML-only, `workspace.rs` shared `.orca/state` defaults & walkers, `CargoBoundaryRule`, `RustWorkspaceFacts`, `PolicyReconcileReport`, `PolicyLockfile`, `RunFsmRecord`, `DeliverySagaRecord`, `GcReport`, `GoalRunRecord`, `LyapunovVector`, `CapToken`, `ContractIR`, `PushCapsule`, `InTotoLink`, `AuditShard`, `OtelSpan`, `RunScorecard`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** Persistent CoW shadow slots (APFS `clonefile(2)` / Linux `FICLONE` / fallback), external `CARGO_TARGET_DIR` + `sccache`, OS sandbox driver (Seatbelt SBPL / `bwrap` / Transactional Airlock + `killpg`), 3-phase wave commit, Local-First Git & Idempotent GitHub Delivery Adapter (`git_delivery`), 3-Tier Lease GC (`gc`) |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax`), `cargo metadata` DAG (internal + external deps & targets), deterministic `RustWorkspaceFacts` extractor (`policy_facts`), `StackGraphResolver`, modular `stacked_store/` SQLite Fact Store, Thin Slicer, Salsa Early Cutoff |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** Modular `ledger/` SQLite WAL ACID store, SHA-256 hash chain, `EXACTLY-ONCE` barriers, OTP 4-Class fault supervision, AIMD + RFC 6298 RTO + Amdahl scheduler, durable `RunFsm`, `slot_leases`, `delivery_sagas`, `human_gates`, and Bounded `GoalSupervisor` (Lyapunov + Oscillation Circuit Breaker) |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler, Token-Budget Push Capsule Projector, Plane-3 Ephemeral Pod `dispatch-spec` compiler |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** `ra_ap_syntax` CST Static Radar + Cargo DAG Boundary Verifier, TCB 4-Quadrant Policy Reconciler & Drift Lock, Detached Activity Runner, 4-Tier Oracles, `in-toto` Chain Verifier, modular Risk-Weighted `sharder/` + `audit-plan` + Shift-Left RFC Seam Checker |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Thin 10-line `main.rs` + modular `cli/` (`policy`, `run`, `goal`, `deliver`, `gc`, `schedule`, `barrier`, `slot`, `serve-mcp`, `validate-packs`, etc.), 4 Runtime Guard Classes, full-parity MCP server (`mcp.rs`), OTel GenAI Scorecard & Active SRE `calibrate`, 5-Axiom CS/OCap verifier |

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
# 1. Zero-panic static lint + full hermetic test suite
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Install single static binary (~/.orca/bin/orca-kernel) & native bot packs (~/.orca/bots/)
./scripts/install-orca-kernel.sh

# 3. Scaffold, triangulate, and lock a repo policy + verify 5 formal CS/OCap axioms
~/.orca/bin/orca-kernel policy init --repo . --preset neutral
~/.orca/bin/orca-kernel policy extract-facts --repo . --out .orca/state/facts.json
~/.orca/bin/orca-kernel policy reconcile --repo .
~/.orca/bin/orca-kernel policy lock --repo .
~/.orca/bin/orca-kernel policy check --repo .
~/.orca/bin/orca-kernel validate-packs --dir ~/.orca/bots
~/.orca/bin/orca-kernel dag --repo .
```
