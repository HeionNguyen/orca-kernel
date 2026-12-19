# UI Decoupling & Testing Reference (`@frontend`)

## 1. Semantic Drill-Down via `lens`
```bash
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode symbol --query <ViewOrState>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode body --query <ViewOrState::handle_action>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode callers --query <ProtocolEvent>
orca-kernel lens --repo . --db .orca-nextgen-state/base.facts.db --mode range --query <rel/path.rs:1-100>
```

## 2. Policy-Driven Layer Boundary Radar
`orca-kernel radar` automatically loads `<repo>/.orca/policy.toml` (including any UI `radar.forbidden_imports` rules defined by the repository):
```bash
orca-kernel radar --repo . --paths <file1,file2,...>
```

## 3. Isolated Execution & Stage Provenance
```bash
orca-kernel slot exec --state-dir .orca-nextgen-state --slot-id <slot> \
  --write-footprint <ui_crate_dir> -- cargo test -p <ui_crate>
orca-kernel mint-receipt \
  --contract .orca-nextgen-state/contract.ir.json --stage <stage-id> \
  --materials-sha <base> --products-sha <head> --out .orca-nextgen-state/receipts.json
orca-kernel record-event --kind task_passed --task-id <stage-id> --wave <w> --role frontend
```
