# UI Decoupling & Testing Reference (`@frontend`)

## 1. Semantic Drill-Down via `lens`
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

## 3. Isolated Execution, Pod Dispatch & Stage Provenance
```bash
# Optional attenuated Plane-3 Ephemeral Pod briefs for sub-stages within your UI frame
orca-kernel dispatch-spec \
  --repo . --db .orca/state/base.facts.db \
  --contract .orca/state/contract.ir.json --wave <w> \
  --domain llm-default --out-dir .orca/state/dispatch-w<w>

orca-kernel slot exec --state-dir .orca/state --slot-id <slot> \
  --write-footprint <ui_crate_dir> -- cargo test -p <ui_crate>
orca-kernel mint-receipt \
  --contract .orca/state/contract.ir.json --stage <stage-id> \
  --materials-sha <base> --products-sha <head> --out .orca/state/receipts.json
orca-kernel record-event --kind task_passed --task-id <stage-id> --wave <w> --role frontend
```
