# Interface & Merge Queue Reference (`@core`)

## 1. Semantic Inspection Before Editing (Host MCP `lens` First)
Prefer Host MCP `lens(repo="<repo>", mode="skeleton"|"symbol"|"body"|"callers"|"range")` over full-file reads (CLI fallback when needed):
```bash
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode symbol --query <SymbolName>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode callers --query <SymbolName>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode body --query <SymbolName>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode range --query <rel/path.rs:1-80>
```

## 2. Policy-Driven Boundary Checks
`orca-kernel radar` automatically loads `<repo>/.orca/policy.toml` (or `--policy <path>`):
```bash
orca-kernel dag --repo .
orca-kernel radar --repo . --paths <file1,file2,...>
```

## 3. Ephemeral Worker Stage Lease, TCB Airlock & Atomic Wave Integration
```bash
# 1. Spawn worktree worker skipping JS setup hooks, then bind signed stage lease (activates Worker MCP)
orca orchestration worker-start --item <n> --worktree new-child --setup skip
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> stage bind \
  --repo . --worktree <worktree> --stage <stage-id> --pack core \
  --base-sha <base-sha> --write-footprint <W_i>

# 2. On `worker_done`: TCB Airlock verifies diff/oracles, mints receipt & settles barrier; then unbind
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> verify-worktree \
  --repo . --worktree <worktree> --stage <stage-id> \
  --contract .orca/state/contract.ir.json --base-sha <base-sha> --task-id <stage-id>
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> stage unbind --worktree <worktree>

# 3. Integrate TCB-verified disjoint wave patches atomically onto `orca/<run-id>`
orca-kernel wave integrate --repo . --contract .orca/state/contract.ir.json --wave <w> --base-sha <base-sha>
```

## 4. Canonical Spec IR Normalization & TCB Deterministic Compilation
Read `.orca/state/policy-facts.json` (`primary_normative` + `gate_script` + `ci_workflow` + `L<n>:` headings for `reference_doc`), pull targeted reference sections via MCP `lens(repo="<repo>", mode="range")`, normalize rules with provenance & `[[conflicts]]` into `.orca/spec.ir.toml`, and compile deterministically via TCB (0 LLM):
```bash
orca-kernel schema spec-ir --example
orca-kernel policy readiness --repo . --write-facts
orca-kernel policy compile --repo . --dossier-out .orca/state/policy-dossier.md
orca-kernel policy check --repo .
```
