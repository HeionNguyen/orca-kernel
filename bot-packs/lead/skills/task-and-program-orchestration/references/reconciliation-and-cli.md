# Reconciliation & CLI Reference (`@lead`)

## 1. Stateful Telemetry & Policy Environment
Set once per slice run so every `orca-kernel` subcommand records hash-chained ledger events and OTel GenAI spans automatically:

```bash
export ORCA_KERNEL_LEDGER=".orca-nextgen-state/kernel.sqlite"
export ORCA_KERNEL_RUN_ID="run-<slice-id>"
export ORCA_KERNEL_TRACE=".orca-nextgen-state/otel.jsonl"
# Optional explicit policy override (auto-discovers <repo>/.orca/policy.toml by default):
export ORCA_KERNEL_POLICY=".orca/policy.toml"
```

## 2. Standard Control-Plane Command Sequence
```bash
# Bootstrap ledger, policy (if absent), DAG, and S-Glean symbol index
orca-kernel init
orca-kernel init-policy --repo . --preset neutral          # or --preset rust-desktop-audio
orca-kernel dag --repo .
orca-kernel index --repo . --db .orca-nextgen-state/base.facts.db

# Compile validated, pairwise-disjoint ContractIR directly from Cargo metadata
orca-kernel compile-contract \
  --repo . --slice-id <slice-id> --base-sha <sha> \
  --targets <crate-a,crate-b> --goal "<objective>" \
  --out .orca-nextgen-state/contract.ir.json

# Project policy-budgeted Push Capsule for a stage
orca-kernel project-capsule \
  --repo . --db .orca-nextgen-state/base.facts.db \
  --contract .orca-nextgen-state/contract.ir.json \
  --stage <stage-id> --out .orca-nextgen-state/capsule-<stage>.md

# Record settled stage outcomes & link cryptographic receipts
orca-kernel record-event --kind task_passed --task-id <stage-id> --wave <w> --role coordinator
orca-kernel mint-receipt \
  --contract .orca-nextgen-state/contract.ir.json --stage <stage-id> \
  --materials-sha <base> --products-sha <head> --out .orca-nextgen-state/receipts.json
```

## 3. Schema Discovery & Quotient Fix
- Inspect exact Draft 2020-12 DTO schemas with examples on demand:
  `orca-kernel schema <contract|verdicts|findings|receipts|assurance-receipt|role|policy> --example`
- Narrow Round-2+ remediation strictly to failing obligations:
  `orca-kernel quotient-fix --contract contract.ir.json --findings findings-r1.json --round 2 --out quotient-fix-r2.json`
- Final release verification:
  `orca-kernel verify-ledger && orca-kernel verify-chain --receipts receipts.json --base-sha <base> --final-sha <head> && orca-kernel scorecard --format markdown`

## 4. Closed-Loop Amdahl Scheduling & Atomic Wave Barriers (`v0.5.0`)
```bash
# Compile Amdahl Cost-Model wave schedule (Inline vs FanOutPods) using live AIMD W(t) + RFC 6298 RTO
orca-kernel schedule plan --repo . --contract .orca-nextgen-state/contract.ir.json --domain llm-default

# Open EXACTLY-ONCE atomic countdown barrier & settle stages idempotently
orca-kernel barrier create --repo . --barrier-id wave-1 --wave 1 --tasks stage-a,stage-b --domain llm-default
orca-kernel barrier settle --task-id stage-a --idempotency-key idem-stage-a --passed true
orca-kernel barrier status --barrier-id wave-1
```

## 5. Plane-3 Ephemeral Pod Dispatch & Shift-Left RFC (`v0.6.0`)
```bash
# Shift-Left RFC Seam Check BEFORE parallel domain coding
orca-kernel audit-plan --repo . --rfc-contract .orca-nextgen-state/contract.ir.json --out-dir .orca-nextgen-state/rfc

# Compile attenuated Plane-3 Ephemeral Pod dispatch briefs for an entire wave
orca-kernel dispatch-spec \
  --repo . --db .orca-nextgen-state/base.facts.db \
  --contract .orca-nextgen-state/contract.ir.json --wave 1 \
  --domain llm-default --out-dir .orca-nextgen-state/dispatch-w1
```

## 6. Zero-Boilerplate Mealy Driver (`run`), Policy Triangulation & Bounded Goal Supervisor (`v0.7.0`)
```bash
# Policy Triangulation & Drift Check
orca-kernel policy extract-facts --repo . --out .orca-nextgen-state/facts.json
orca-kernel policy reconcile --repo .
orca-kernel policy check --repo .

# Standard single-slice Mealy driver (zero workflow prose needed in prompt)
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite --run-id <run-id> run start --repo . --intent "<slice>"
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite --run-id <run-id> run next --repo .
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite --run-id <run-id> run advance --repo . --state <next-state>

# Opt-in Bounded Closed-Loop Goal Supervisor (multi-milestone + Lyapunov/Oscillation breaker)
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite goal start --repo . --goal-id <id> --title "<title>" --milestones "M1,M2"
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite goal tick --repo . --goal-id <id> --findings .orca-nextgen-state/findings.json
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite goal tick --repo . --goal-id <id> --passed --commit-sha <sha>
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite goal status --goal-id <id>
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite goal pause --goal-id <id> --reason "awaiting review"
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite goal resume --goal-id <id> --reset-stagnation
```
