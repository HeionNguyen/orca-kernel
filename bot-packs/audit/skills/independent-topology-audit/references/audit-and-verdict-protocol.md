# Audit & Verdict Protocol Reference (`@audit`)

## 0. Independent Canonical Spec IR Completeness Audit (Clark-Wilson SoD)
When `RunFsm` is in `policy_syncing`:
- Cross-check `.orca/spec.ir.toml` against `.orca/state/policy-facts.json` and raw normative docs (`AGENTS.md`, `docs/*.md`, `scripts/*.sh`).
- Verify every workspace crate is mapped to a tier (`Q3 == 0`), every `P0` forbidden dependency & RT zone invariant is captured with `provenance`, every repo gate script is wired under `[[verification_gates]]`, and any contradiction between raw docs is surfaced in `[[conflicts]]`.
- Verify TCB compilation reports `Q4 == 0` and zero unexpected `security_downgrades`:
```bash
orca-kernel policy compile --repo . --dossier-out .orca/state/policy-dossier.md
```

## 1. Shift-Left RFC Seam Check & Risk-Weighted Audit Plan
```bash
# Shift-Left RFC Seam Check BEFORE parallel domain implementation
orca-kernel audit-plan \
  --repo . --db .orca/state/base.facts.db \
  --rfc-contract .orca/state/contract.ir.json \
  --out-dir .orca/state/rfc-check

# Risk-Weighted, Token-Budgeted Audit Execution Plan + Shard Export
orca-kernel audit-plan \
  --repo . --base <base-sha> --head <head-sha> \
  --domain llm-default --out-dir .orca/state/audit-r1
```

## 1. Policy-Driven Sharding & Global Seam Export
`audit-shard` auto-discovers `<repo>/.orca/policy.toml` (or uses `--policy <path>`) and writes per-shard Markdown files, `shards.json`, and `summary.json` directly:
```bash
orca-kernel audit-shard \
  --repo . --base <base-sha> --head <head-sha> \
  --out-dir .orca/state/audit-r1
```

## 2. Targeted Semantic Verification & Supply-Chain Checks
```bash
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode body --query <Type::method>
orca-kernel lens --repo . --db .orca/state/base.facts.db --mode callers --query <ChangedSymbol>
orca-kernel radar --repo . --paths <file1,file2,...>
orca-kernel tier-c --repo . --crate-name <crate> --crate-root-rel crates/<crate> --tool kani --p0-kernel
orca-kernel verify-chain --receipts .orca/state/receipts.json --base-sha <base> --final-sha <head>
```

## 3. Schema-First Verdict Reduction (`review-rN.json` + `findings-rN.json`)
```bash
orca-kernel schema verdicts --example
orca-kernel audit-reduce \
  --round 1 \
  --verdicts .orca/state/verdicts-r1.json \
  --receipts .orca/state/receipts.json \
  --base-sha <base-sha> --final-sha <head-sha> \
  --out .orca/state/review-r1.json \
  --findings-out .orca/state/findings-r1.json
```
