# Changelog

All notable changes to `orca-kernel` are documented in this file.

## [0.9.0] — Canonical Spec IR → TCB Deterministic Policy Compiler & Zero-Touch Auto Policy Triangulation

### Phase 1 — Out-of-Band `in_repo` `.orca/`, Worktree Resolution, `.git/info/exclude` & Shadow Backup
- Excluded the entire `.orca/` directory out-of-band in `is_ignored_workspace_rel_path` (zero backward compatibility) so `main_repo`, linked `git worktree`s, and `git archive <base_sha>` TCB slots share identical `TreeSnapshot` hashes.
- Added zero-subprocess `< 0.1ms` `resolve_git_common_dir`, `resolve_main_repo_root`, and idempotent `ensure_git_info_exclude_orca` (writes `.orca/` to `<git-common-dir>/info/exclude` with zero edits to `.gitignore` and zero tracked `.orca/` files), plus automatic worktree inheritance in `WorkspacePolicy::load_for_repo`.
- Upgraded `orca-kernel doctor` repo hygiene checks to validate `git check-ignore -q --no-index`, warn on tracked `.orca/` files (`git ls-files -- .orca`), and warn on unconfigured neutral scaffolds in multi-crate workspaces.
- Added read-only shadow backup cache at `~/.orca/kernel/policy-cache/<repo_hash>/` (`policy_cache.rs`, automatic on `policy lock`, recoverable after `git clean -fdx` via `orca-kernel policy restore`).

### Phase 2 — `CanonicalSpecIR` (Schema v1), TCB Policy Compiler (0 LLM), 6 Policy Floor Guards & Airlock Verification Gates
- Added validated `CanonicalSpecIR` (`spec_ir.rs`, `#[serde(try_from = "RawCanonicalSpecIR")]`), `SpecVerificationGate`, `PolicyReadinessState`, and `PolicyReadinessReport`; extended `WorkspacePolicy` with `verification_gates` and `PolicyLockfile` with `spec_ir_sha256`.
- Built the 0-LLM deterministic TCB Policy Compiler (`policy_compiler.rs`): compiles `.orca/spec.ir.toml` + `RustWorkspaceFacts` into `.orca/policy.toml`, read-only 1-way `.orca/SPEC-CANONICAL.md`, and 1-page `.orca/state/policy-dossier.md`, paired with a Monotonic Security Ratchet (`detect_security_downgrades`) and `assess_policy_readiness`.
- Fixed multi-crate neutral scaffold false-green in `policy_reconcile.rs` (flags all crates as `Q3 UncoveredReality`), enforced **6 TCB Policy Floor Invariants** (`Q4 HardConflict` blocking self-policy weakening), and added `.orca/spec.ir.toml` drift detection to `check_policy_drift`.
- Extended `verify_external_worktree` in `airlock.rs` to execute stage-scoped `policy.verification_gates` (such as `./scripts/repo-gate.sh`) inside the TCB CoW Slot sandbox.
- Added CLI commands `orca-kernel policy readiness [--write-facts]`, `orca-kernel policy compile`, and `orca-kernel policy schema --spec-ir [--example]`.

### Phase 3 — Zero-Touch `PolicySyncing` Mealy `RunFsm` & TCB `bootstrapped` Enforcement
- Enriched `RustWorkspaceFacts` with Markdown `#`/`##`/`###` heading extraction (up to 25 per doc, ignoring fenced code blocks) and `git_excluded_orca`.
- Extended Mealy `RunFsm` with `RunFsmState::PolicySyncing`, `NextActionKind::BootstrapPolicy`, `OrcaError::PolicyViolation`, and `NextActionDirective.policy_readiness`.
- Wired `run start|next` to automatically exclude `.orca/`, write `.orca/state/policy-facts.json`, transition `Idle -> PolicySyncing`, and emit `BootstrapPolicy` directives whenever a repo is not `ReadyLocked`; hard-blocked `run advance --state bootstrapped` at the TCB layer until `PolicyReadinessState::ReadyLocked`.

### Phase 4 — Control Bot Pack Updates, Compiled `isor-studio` Spec IR Example, Full-Lifecycle E2E & Release `0.9.0`
- Updated `@lead`, `@core`, `@audit`, and `@ops` Control Bot Packs (`SKILL.md` + `references/*.md`) for the zero-touch `run start` → `PolicySyncing` → `spec.ir.toml` → `policy compile` → 1-Click `needs-you` → `policy lock` → `policy restore` lifecycle (6/6 packs, 5/5 axioms, 0 advisories).
- Added `examples/isor-studio.spec.ir.toml` (exact 4-tier, 17-crate architecture + `scripts/repo-gate.sh`) and regenerated `examples/isor-studio.policy.toml` directly via `orca-kernel policy compile` (`Q4 = 0, Q3 = 0`).
- Added full-lifecycle E2E test suite (`v090_canonical_policy_compiler_e2e_suite.rs`) verifying zero-touch policy bootstrap, strict `OSS-HYGIENE` gate parity, Airlock `verification_gates`, `wave integrate`, `doctor --strict` 6/6 PASS, and `git clean -fdx` recovery via `policy restore`.

## [0.8.1] — StablyAI Orca CLI Wire-Format & Doctor Compatibility Hotfix
- Unwrapped StablyAI Orca's `RuntimeRpcSuccess<T>` JSON envelope (`{ ok: true, result: ... }`) in `OrcaCliAdapter` across `orca status --json` (reading `result.runtime.reachable` & `result.runtime.appVersion`), `orca mcp list --json`, and `orca bot list --json`.
- Added read-only host MCP enrichment from StablyAI Orca's `<userData>/mcp-servers/.orca/bot-tools.json` (`~/Library/Application Support/orca` on macOS, `${XDG_CONFIG_HOME:-~/.config}/orca` on Linux, or `ORCA_USER_DATA_PATH` / `--orca-user-data-dir`) so `orca-kernel doctor` inspects `command`, `serve-mcp --auto-discover`, and `sharedProcess` even though `orca mcp list --json` redacts them, while gracefully passing on CLI-only metadata when the local host file is absent.
- Fixed `OrcaCliAdapter::publish_human_gate` to pass `--id <item_id>` matching `orca bot item set` (`src/cli/bots/bot-items.ts`), and updated the Phase 4 E2E mock `orca` shim to emit authentic `RuntimeRpcSuccess` envelopes.

## [0.8.0] — StablyAI Orca Runtime Integration Layer

### Phase 1 — Dedicated Namespace, Version-Locked Skills & Mode S1 Surgical Bot Sync
- Migrated default kernel installation namespace to `~/.orca/kernel/{bin,packs}` and Universal Worker Skill stub to `~/.agents/skills/orca-kernel-worker/SKILL.md` (zero direct mutation of `~/.orca/bots/` by `scripts/install-orca-kernel.sh`).
- Added `orca-kernel skills list|get|install-worker-stub` serving embedded version-locked skill guides directly from the binary.
- Added `orca-kernel sync-bots` (Mode S1): read-only discovery of UI-created bots via `~/.orca/bots/*/bot.json`, full atomic overwrite of `SOUL.md` with role marker (`<!-- orca-kernel:role=<role> -->`), surgical update of `skills/orca-kernel-<role>/`, zero touch on `bot.json`, `AGENTS.md`, `CLAUDE.md`, `MEMORY.md`, `memory/`, and `.orca/bot-tools.json`.
- Preserved 100% UI-selected model inheritance across all 6 Control Bots (`@lead`, `@core`, `@backend`, `@frontend`, `@audit`, `@ops`) with zero model-routing logic in the kernel.

### Phase 2 — Single Host MCP Server (`--auto-discover`) & HMAC-Signed Stage Leases
- Removed legacy raw Unix Domain Socket (`OcapSocketServer` / `serve-ocap-socket`) completely (zero backward compatibility).
- Added HMAC-SHA256 (`RFC 4231`) signed `<worktree>/.orca/stage-lease.json` (`orca-kernel stage bind|unbind`) backed by per-repo `.orca/state/lease.key` (`0600`).
- Implemented single Host MCP Server (`orca-kernel serve-mcp --auto-discover`, `stdio`, `sharedProcess = false`) with lazy reload and 3-context `cwd` resolution (`WorkerLease`, `ControlBot`, `UnboundReadOnly`), enforcing write-frame confinement and held-out denial fail-closed.

### Phase 3 — `ExternalWorktree` Substrate, TCB Airlock (`verify-worktree`) & Atomic `wave integrate`
- Added Git-native `ExternalWorktree` substrate (`extract_external_worktree_diff`, `assert_held_out_immutable`, `materialize_base_sha_into_slot` via `git archive | tar`, `checkout_or_create_integration_branch`, `commit_integrated_wave_git`) with zero 2-tier vault and zero repo-level soft guards.
- Fixed ignored regular-file filtering in `TreeSnapshot::capture` and `clone_dir_recursive` so `.git` worktree pointer files and `.orca/stage-lease.json` are excluded consistently.
- Added 6-step TCB Airlock (`orca-kernel verify-worktree`) running diff/frame/held-out immutability, policy drift lock, `ra_ap_syntax` CST Radar, Cargo DAG boundary check, OS-sandboxed public + held-out oracles, optional Tier B+ diff-scoped mutation, TCB-only `AssuranceReceipt` + `InTotoLink` minting, `QuotientFix` generation, and `EXACTLY-ONCE` barrier settlement.
- Added `orca-kernel wave integrate` enforcing cryptographic TCB receipt verification against live worktree hashes (anti-TOCTOU) and pairwise disjointness (`W_i ∩ W_j = ∅`).
- Tightened Clark-Wilson separation of duty by revoking standalone `mint-receipt` from mutating domain packs (`core`, `backend`, `frontend`).

### Phase 4 — `ExecutionRuntimeAdapter`, Durable `external_dispatches` & `orca-kernel doctor`
- Extended SQLite WAL ledger with `external_dispatches` table (`record_external_dispatch`, `update_external_dispatch_status`, `list_external_dispatches`, `list_active_external_dispatches`), hooked into `stage bind|unbind` and surfaced in `recover_from_ledger` (`RecoveryReport.active_external_dispatches`).
- Isolated StablyAI Orca CLI interactions inside `orca-kernel` behind `ExecutionRuntimeAdapter` / `OrcaCliAdapter` (`orca-kernel adapter orca health|bots|mcp-list|publish-gate`) with hard subprocess timeouts, strict `serde` parsing, and Native Human Gate review cards (`needs-you` with `--comment-file`).
- Added 1-command 6-point diagnostics (`orca-kernel doctor [--format json|text] [--strict]`).
- Bumped workspace version to `0.8.0` and verified full lifecycle end-to-end on macOS and Ubuntu CI.

## [0.7.0] — Rust-First Purification, Policy Triangulation & Bounded Autonomy
- 7-crate strictly acyclic Rust 2024 workspace implementing all 6 architectural blocks (`D-KPN`, `T-CoW`, `S-Glean`, `PC-AGC`, `S-VAA`, `OCap-ACI`).
- Lossless `ra_ap_syntax` CST Radar, Cargo DAG Boundary Verifier, 4-Quadrant Policy Triangulation & Drift Lock, Mealy Run Driver, Local-First Git & GitHub Delivery Saga, 3-Tier Lease GC, and Bounded Goal Supervisor.
