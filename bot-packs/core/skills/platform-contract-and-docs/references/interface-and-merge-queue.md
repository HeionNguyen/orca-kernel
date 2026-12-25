# Interface & Merge Queue Reference (`@core`)

## 1. Semantic Inspection Before Editing
Prefer targeted CST-backed queries over full-file reads:
```bash
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode symbol --query <SymbolName>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode callers --query <SymbolName>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode body --query <SymbolName>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode range --query <rel/path.rs:1-80>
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
orca-kernel slot commit --state-dir .orca/state --repo . --manifest wave-commit.json
orca-kernel mint-receipt \
  --contract .orca/state/contract.ir.json --stage <stage-id> \
  --materials-sha <base> --products-sha <head> --out .orca/state/receipts.json
orca-kernel record-event --kind task_passed --task-id <stage-id> --wave <w> --role core
```

## 4. Canonical Spec IR Normalization & TCB Deterministic Compilation
Read `.orca/state/policy-facts.json` (DAG, lints, entrypoints, normative doc headings) plus raw normative docs (`AGENTS.md`, `docs/*.md`, `scripts/*.sh`), normalize rules with provenance & `[[conflicts]]` into `.orca/spec.ir.toml` (Single Source of Truth), and compile deterministically via TCB (0 LLM) into `.orca/policy.toml`, `.orca/SPEC-CANONICAL.md`, and `.orca/state/policy-dossier.md`:
```bash
orca-kernel policy schema --spec-ir --example
orca-kernel policy readiness --repo . --write-facts
orca-kernel policy compile --repo . --dossier-out .orca/state/policy-dossier.md
orca-kernel policy check --repo .
```
