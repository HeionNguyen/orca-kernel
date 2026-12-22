# Interface & Merge Queue Reference (`@core`)

## 1. Semantic Inspection Before Editing
Prefer targeted CST-backed queries over full-file reads:
```bash
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode symbol --query <SymbolName>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode callers --query <SymbolName>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode body --query <SymbolName>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode range --query <rel/path.rs:1-80>
```

## 2. Policy-Driven Boundary Checks
`orca-kernel radar` automatically loads `<repo>/.orca/policy.toml` (or `--policy <path>`) to evaluate repo-defined entrypoint limits, layer import boundaries, and generic safety checks:
```bash
orca-kernel dag --repo .
orca-kernel radar --repo . --paths <file1,file2,...>
```

## 3. Reproducible Wave Integration & Receipts
When integrating multiple pairwise-disjoint CoW slots back into the repository:
```bash
orca-kernel slot commit --state-dir .orca-nextgen-state --repo . --manifest wave-commit.json
orca-kernel mint-receipt \
  --contract .orca-nextgen-state/contract.ir.json --stage <stage-id> \
  --materials-sha <base> --products-sha <head> --out .orca-nextgen-state/receipts.json
orca-kernel record-event --kind task_passed --task-id <stage-id> --wave <w> --role core
```

## 4. Policy Triangulation & Architectural Drift Verification (`v0.7.0`)
Extract compiler ground-truth facts (`cargo metadata`, `[workspace.lints]`, entrypoints, normative docs), author/update `.orca/policy.toml` with provenance anchors, and verify all 4 reconciliation quadrants before ratification:
```bash
orca-kernel policy extract-facts --repo . --out .orca-nextgen-state/facts.json
orca-kernel policy reconcile --repo .
orca-kernel policy check --repo .
```
