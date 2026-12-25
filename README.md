# `orca-kernel` (`v0.9.0`) — Rust-First Agentic Governance & Verification Kernel

Greenfield Rust 2024 single static binary (`orca-kernel`, zero Python/venv runtime dependencies, zero TypeScript/Electron plugins) implementing all 6 architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`), the **StablyAI Orca Runtime Integration Layer**, and the **`v0.9.0` Canonical Spec IR → TCB Deterministic Policy Compiler** with zero-touch auto-policy triangulation.

> **Separation of Concerns:** StablyAI Orca provides the **Bot Group UI, model selection, Ephemeral Workers, and CoW Git Worktrees**; `orca-kernel` provides **Canonical Spec IR deterministic policy compilation, OCap capability scoping, Separation-Logic frame verification, TCB Airlock admission, cryptographic `in-toto` receipts, atomic wave integration, and 1-Click Human-Gated delivery**.

## Quick Setup with StablyAI Orca (3 Steps)

### Step 1 — Install `~/.orca/kernel/` & Universal Worker Skill Stub
```bash
./scripts/install-orca-kernel.sh
```
Installs:
- `~/.orca/kernel/bin/orca-kernel` — single static Rust binary
- `~/.orca/kernel/packs/{lead,core,backend,frontend,audit,ops}/` — 6 governance packs verified against 5 formal CS/OCap axioms
- `~/.agents/skills/orca-kernel-worker/SKILL.md` — compact universal worker stub (zero touch on `~/.orca/bots/`)

### Step 2 — Register 1 Host MCP Server & Create 6 Control Bots in Orca UI
1. In **StablyAI Orca Settings → MCP Servers**, register **one** Host MCP Server:
   - **Name:** `orca-kernel`
   - **Command:** `~/.orca/kernel/bin/orca-kernel`
   - **Args:** `["serve-mcp", "--auto-discover"]`
   - **Shared Process:** `false` *(required so each bot/worktree inherits its own `cwd`)*
   - **Enable for new workspaces:** `true`
2. In **StablyAI Orca UI**, create 6 Control Bots in a Bot Group (`lead`, `core`, `backend`, `frontend`, `audit`, `ops`), pick your desired model per bot directly in the Orca UI (100% inherited by the kernel — zero model-routing override), and enable **Host MCP servers**.

### Step 3 — Sync Control Bots & Run 1-Command Diagnostics
```bash
~/.orca/kernel/bin/orca-kernel sync-bots
~/.orca/kernel/bin/orca-kernel doctor --repo . --format text
```
- `sync-bots` (Mode S1) reads `~/.orca/bots/*/bot.json` read-only, atomically overwrites `SOUL.md` with role markers (`<!-- orca-kernel:role=<role> -->`), and surgically updates `skills/orca-kernel-<role>/` while **never touching** `bot.json`, `AGENTS.md`, `CLAUDE.md`, `MEMORY.md`, `memory/`, or `.orca/bot-tools.json`.
- `doctor` verifies all 6 integration invariants: `~/.orca/kernel/` binary & packs, `~/.agents/skills/orca-kernel-worker/SKILL.md`, `orca` CLI health, Host MCP configuration (`--auto-discover`, non-shared), all 6 synced Control Bots, and out-of-band repository `.orca/` policy lock & `.git/info/exclude` hygiene (including multi-crate neutral scaffold warnings).

## Core Capabilities

1. **Zero-Touch Canonical Spec IR → TCB Deterministic Policy Compiler (`policy readiness|compile|lock|check|restore`):**
   - **Out-of-Band `in_repo` `.orca/`:** Stored in `<main_repo>/.orca/` and automatically excluded via `<git-common-dir>/info/exclude` (zero edits to `.gitignore`, zero tracked `.orca/` files in `git ls-files`, `< 0.1ms` worktree → `main_repo` inheritance, identical `TreeSnapshot` hashes across `main_repo` and linked worktrees, plus shadow backup at `~/.orca/kernel/policy-cache/<repo_hash>/` surviving `git clean -fdx` via `policy restore`).
   - **Single Source of Truth (0 Dual-Truth Drift):** When `run start` encounters a fresh, unconfigured, or drifted repo, `RunFsm` automatically enters `PolicySyncing`, writes `.orca/state/policy-facts.json` (DAG + lints + entrypoints + Markdown doc headings), coordinates `@core` (author `.orca/spec.ir.toml`) + `@audit` (independent completeness audit) → **TCB `policy compile` (0 LLM)** lowering into `.orca/policy.toml` + read-only `.orca/SPEC-CANONICAL.md` + 1-page `.orca/state/policy-dossier.md` enforced by **6 TCB Policy Floor Guards** & **Monotonic Security Ratchet** → `@ops` publishes a **1-Click Native `needs-you` Approval Card** → `policy lock` → `run advance --state bootstrapped` (hard-blocked at TCB layer until `ready_locked`).
2. **Single Host MCP Server with 3-Context `cwd` Auto-Discovery (`serve-mcp --auto-discover`):**
   - **WorkerLease:** Discovers `<worktree>/.orca/stage-lease.json` (HMAC-SHA256 signed via `.orca/state/lease.key`) with lazy reload — grants `lens`, `edit_in_frame` (strictly inside `W_i`, rejecting `held_out_prefixes`), `verify`, and `checkpoint`.
   - **ControlBot:** Discovers `bot.json` + `SOUL.md` role marker — grants read/coordination surface strictly per `role.json` with zero direct source mutations.
   - **UnboundReadOnly:** Fails closed to read-only `lens` with zero mutation authority.
3. **TCB Airlock (`verify-worktree`) & Atomic Wave Integrator (`wave integrate`):**
   - Single-layer Git-native held-out immutability (zero 2-tier vault, zero repo-level `.claude/settings.json` soft guards).
   - Extracts real worktree diffs against `base_sha`, enforces `touched ⊆ W_i` and `touched ∩ held_out_prefixes = ∅`, checks `policy.lock` drift + `ra_ap_syntax` CST Radar + Cargo DAG boundaries, materializes clean `base_sha` into an ephemeral TCB CoW Slot (`git archive | tar`), executes public + held-out oracles AND stage-scoped declarative `policy.verification_gates` (e.g. `./scripts/repo-gate.sh`) inside OS Sandbox (`Seatbelt`/`bwrap`), and mints TCB-only `AssuranceReceipt` + `in-toto` Link.
   - `wave integrate` cryptographically verifies every stage receipt against the live worktree hash (blocking post-verify TOCTOU), enforces pairwise disjointness `W_i ∩ W_j = ∅`, and commits atomically onto a non-protected branch (`orca/<run_id>`).
4. **Isolated Execution Runtime Adapter (`adapter orca`) & Bounded Autonomy:**
   - Wraps StablyAI Orca CLI behind `ExecutionRuntimeAdapter` (`OrcaCliAdapter`) with hard subprocess timeouts, strict `serde` parsing, Native Human Gate review cards (`adapter orca publish-gate`), durable `external_dispatches`, Mealy `run`, `goal` (Lyapunov + Oscillation Circuit Breaker), `deliver prepare|publish|approve-gate`, 3-Tier Lease `gc`, AIMD + RFC 6298 RTO `schedule`, `EXACTLY-ONCE` `barrier`, and OTel GenAI `scorecard` + `calibrate`.

## Strictly Acyclic 7-Crate Workspace DAG

| Tier | Crate | Responsibility |
| :--- | :--- | :--- |
| **0** | `crates/orca-types` | Canonical validated schemas (`spec_ir.rs` Schema v1, `policy/` v2 TOML, `StageLease`, `ExternalDispatchRecord`, `ContractIR`, `CapToken`, `InTotoLink`, `RunScorecard`, out-of-band `.orca/` & worktree resolver in `workspace.rs`) |
| **1** | `crates/orca-substrate` | **Block 2 (`T-CoW`):** CoW shadow slots, `ExternalWorktree` diff & `base_sha` archive materialization, OS Sandbox (`Seatbelt`/`bwrap`), 3-phase wave commit, Git/GitHub Delivery Adapter, 3-Tier Lease GC |
| **1** | `crates/orca-intel` | **Block 3 (`S-Glean`):** Lossless Rust 2024 CST (`ra_ap_syntax`), `cargo metadata` DAG, `RustWorkspaceFacts` (with Markdown heading extraction & git-exclusion probe), `StackGraphResolver`, `stacked_store/` SQLite Fact Store, Thin Slicer |
| **1** | `crates/orca-engine` | **Block 1 (`D-KPN`):** Modular SQLite WAL ACID ledger (`events`, `barriers`, `tasks`, `human_gates`, `run_fsm` with `PolicySyncing`, `slot_leases`, `delivery_sagas`, `goal_runs`, `external_dispatches`), SHA-256 hash chain, AIMD + RFC 6298 RTO scheduler, crash recovery, Bounded `GoalSupervisor` |
| **2** | `crates/orca-contract` | **Block 4 (`PC-AGC`):** Separation-Logic Frame Disjointness validator, DAG-to-ContractIR compiler, Quotient Fix Compiler, Token-Budget Push Capsule Projector, Plane-3 `dispatch-spec` |
| **2** | `crates/orca-verify` | **Block 5 (`S-VAA`):** `policy_compiler.rs` (0-LLM TCB compiler, Monotonic Security Ratchet, `assess_policy_readiness`), 4-Quadrant Policy Reconciler + 6 TCB Policy Floor Guards + `spec.ir.toml` Drift Lock, `verify_external_worktree` TCB Airlock (with stage `verification_gates`), `ra_ap_syntax` CST Radar, Detached Activity Runner, 4-Tier Oracles, `in-toto` Verifier, Risk-Weighted `sharder/` |
| **3** | `crates/orca-kernel` | **Block 6 (`OCap-ACI`):** Thin `main.rs`, modular `cli/`, `policy_cache.rs` shadow backup/restore, single Host `serve-mcp --auto-discover` (`mcp.rs` + `mcp_autodiscover.rs`), `stage_lease.rs`, `sync_bots.rs`, `skills.rs`, `adapter/` (`ExecutionRuntimeAdapter` + `OrcaCliAdapter`), `doctor.rs`, OTel `scorecard` & `calibrate`, 5-Axiom pack verifier |

## Build & Verify (macOS & Linux)

```bash
# 1. Zero-panic static lint + full hermetic test suite
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 2. Validate 6 governance packs against all 5 formal CS/OCap axioms
cargo run --locked --bin orca-kernel -- validate-packs --dir bot-packs
```
