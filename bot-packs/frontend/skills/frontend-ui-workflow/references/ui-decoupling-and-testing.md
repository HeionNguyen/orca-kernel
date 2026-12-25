# UI Decoupling & Testing Reference (`@frontend`)

## 1. Semantic Drill-Down (Host MCP `lens` First)
Prefer Host MCP `lens(repo="<repo>", mode="skeleton"|"symbol"|"body"|"callers"|"range")` (CLI fallback when needed):
```bash
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode symbol --query <ViewOrState>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode body --query <ViewOrState::handle_action>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode callers --query <ProtocolEvent>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode range --query <rel/path.rs:1-100>
```

## 2. Policy-Driven Layer Boundary Radar
`orca-kernel radar` automatically loads `<repo>/.orca/policy.toml` (including UI `radar.forbidden_imports` and `radar.cargo_boundaries` rules defined by the repository):
```bash
orca-kernel radar --repo . --paths <file1,file2,...>
```

## 3. Ephemeral Worker Stage Lease & TCB Airlock Verification
```bash
# 1. Spawn worktree worker skipping JS setup hooks, then bind signed stage lease (activates Worker MCP)
orca orchestration worker-start --item <n> --worktree new-child --setup skip
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> stage bind \
  --repo . --worktree <worktree> --stage <stage-id> --pack frontend \
  --base-sha <base-sha> --write-footprint <ui_crate_dir>

# 2. On `worker_done`: TCB Airlock verifies diff/oracles, mints receipt & settles barrier; then unbind
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> verify-worktree \
  --repo . --worktree <worktree> --stage <stage-id> \
  --contract .orca/state/contract.ir.json --base-sha <base-sha> --task-id <stage-id>
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> stage unbind --worktree <worktree>
```
