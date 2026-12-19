# Domain Execution & Oracles Reference (`@backend`)

## 1. Targeted Semantic Drill-Down (`lens`)
```bash
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode body --query <Type::method>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode callers --query <symbol>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode thin_slice --query <symbol> --depth 2
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode range --query <rel/path.rs:1-120>
```

## 2. Policy-Parameterized Static Radar & Selective Tier C
`orca-kernel radar` automatically reads `<repo>/.orca/policy.toml` (including `radar.critical_rt_paths` and `radar.forbidden_imports`):
```bash
orca-kernel radar --repo . --paths <file1,file2,...>
orca-kernel tier-c --repo . --crate-name <crate> --crate-root-rel crates/<crate> --tool kani --p0-kernel
```

## 3. Isolated CoW Slot Execution & Stage Provenance
```bash
orca-kernel slot provision --state-dir .orca-nextgen-state --slot-id <slot> --repo .
orca-kernel slot exec --state-dir .orca-nextgen-state --slot-id <slot> \
  --write-footprint <crate_dir> -- cargo test -p <crate>
orca-kernel mint-receipt \
  --contract .orca-nextgen-state/contract.ir.json --stage <stage-id> \
  --materials-sha <base> --products-sha <head> --out .orca-nextgen-state/receipts.json
orca-kernel record-event --kind task_passed --task-id <stage-id> --wave <w> --role backend
```
