# Audit & Verdict Protocol Reference (`@audit`)

## 0. Shift-Left RFC Seam Check & Risk-Weighted Audit Plan (`v0.6.0`)
```bash
# Shift-Left RFC Seam Check BEFORE parallel domain implementation
orca-kernel audit-plan \
  --repo . --db .orca-nextgen-state/base.facts.db \
  --rfc-contract .orca-nextgen-state/contract.ir.json \
  --out-dir .orca-nextgen-state/rfc-check

# Risk-Weighted, Token-Budgeted Audit Execution Plan + Shard Export
orca-kernel audit-plan \
  --repo . --base <base-sha> --head <head-sha> \
  --domain llm-default --out-dir .orca-nextgen-state/audit-r1
```

## 1. Policy-Driven Sharding & Global Seam Export
`audit-shard` auto-discovers `<repo>/.orca/policy.toml` (or uses `--policy <path>`) and writes per-shard Markdown files, `shards.json`, and `summary.json` directly:
```bash
orca-kernel audit-shard \
  --repo . --base <base-sha> --head <head-sha> \
  --out-dir .orca-nextgen-state/audit-r1
```

## 2. Targeted Semantic Verification & Supply-Chain Checks
```bash
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode body --query <Type::method>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode callers --query <ChangedSymbol>
orca-kernel radar --repo . --paths <file1,file2,...>
orca-kernel tier-c --repo . --crate-name <crate> --crate-root-rel crates/<crate> --tool kani --p0-kernel
orca-kernel verify-chain --receipts .orca-nextgen-state/receipts.json --base-sha <base> --final-sha <head>
```

## 3. Schema-First Verdict Reduction (`review-rN.json` + `findings-rN.json`)
```bash
orca-kernel schema verdicts --example
orca-kernel audit-reduce \
  --round 1 \
  --verdicts .orca-nextgen-state/verdicts-r1.json \
  --receipts .orca-nextgen-state/receipts.json \
  --base-sha <base-sha> --final-sha <head-sha> \
  --out .orca-nextgen-state/review-r1.json \
  --findings-out .orca-nextgen-state/findings-r1.json
```
