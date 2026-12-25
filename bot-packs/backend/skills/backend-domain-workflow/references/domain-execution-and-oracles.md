# Domain Execution & Oracles Reference (`@backend`)

## 1. Targeted Semantic Drill-Down (Host MCP `lens` First)
Prefer Host MCP `lens(repo="<repo>", mode="skeleton"|"body"|"callers"|"thin_slice"|"range")` (CLI fallback when needed):
```bash
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode body --query <Type::method>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode callers --query <symbol>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode thin_slice --query <symbol> --depth 2
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode range --query <rel/path.rs:1-120>
```

## 2. Policy-Parameterized Static Radar & Selective Tier C
`orca-kernel radar` automatically reads `<repo>/.orca/policy.toml` (including `radar.critical_rt_paths`, `radar.forbidden_imports`, and `radar.cargo_boundaries`):
```bash
orca-kernel radar --repo . --paths <file1,file2,...>
orca-kernel tier-c --repo . --crate-name <crate> --crate-root-rel crates/<crate> --tool kani --p0-kernel
```

## 3. Ephemeral Worker Stage Lease & TCB Airlock Verification
```bash
# 1. Spawn worktree worker skipping JS setup hooks, then bind signed stage lease (activates Worker MCP)
orca orchestration worker-start --item <n> --worktree new-child --setup skip
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> stage bind \
  --repo . --worktree <worktree> --stage <stage-id> --pack backend \
  --base-sha <base-sha> --write-footprint <crate_dir>

# 2. On `worker_done`: TCB Airlock verifies diff/oracles, mints receipt & settles barrier; then unbind
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> verify-worktree \
  --repo . --worktree <worktree> --stage <stage-id> \
  --contract .orca/state/contract.ir.json --base-sha <base-sha> --task-id <stage-id>
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> stage unbind --worktree <worktree>
```
