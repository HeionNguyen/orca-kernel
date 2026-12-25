# Reconciliation & CLI Reference (`@lead`)

## 1. Stateful Telemetry & Policy Environment
Set once per slice run so every `orca-kernel` subcommand records hash-chained ledger events and OTel GenAI spans automatically:

```bash
export ORCA_KERNEL_LEDGER=".orca/state/kernel.sqlite"
export ORCA_KERNEL_RUN_ID="run-<slice-id>"
export ORCA_KERNEL_TRACE=".orca/state/otel.jsonl"
# Optional explicit policy override (auto-discovers <repo>/.orca/policy.toml by default):
export ORCA_KERNEL_POLICY=".orca/policy.toml"
```

## 2. Standard Control-Plane Command Sequence
```bash
# Start Mealy RunFsm directly (auto-detects policy readiness; enters `policy_syncing` if missing/scaffold/drifted)
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> run start --repo . --intent "<objective>"
orca-kernel dag --repo .
orca-kernel index --repo . --db .orca/state/base.facts.db

# Compile validated, pairwise-disjoint ContractIR directly from Cargo metadata
orca-kernel compile-contract \
  --repo . --slice-id <slice-id> --base-sha <sha> \
  --targets <crate-a,crate-b> --goal "<objective>" \
  --out .orca/state/contract.ir.json

# Project policy-budgeted Push Capsule for a stage
orca-kernel project-capsule \
  --repo . --db .orca/state/base.facts.db \
  --contract .orca/state/contract.ir.json \
  --stage <stage-id> --out .orca/state/capsule-<stage>.md

# Record settled stage outcomes & link cryptographic receipts
orca-kernel record-event --kind task_passed --task-id <stage-id> --wave <w> --role coordinator
orca-kernel mint-receipt \
  --contract .orca/state/contract.ir.json --stage <stage-id> \
  --materials-sha <base> --products-sha <head> --out .orca/state/receipts.json
```

## 3. Schema Discovery & Quotient Fix
- Inspect exact Draft 2020-12 DTO schemas with examples on demand:
  `orca-kernel schema <contract|verdicts|findings|receipts|assurance-receipt|role|policy|spec-ir|delivery-evidence|facts|reconcile|goal> --example`
- Narrow Round-2+ remediation strictly to failing obligations:
  `orca-kernel quotient-fix --contract .orca/state/contract.ir.json --findings .orca/state/findings-r1.json --round 2 --out .orca/state/quotient-fix-r2.json`
- Final release verification:
  `orca-kernel verify-ledger && orca-kernel verify-chain --receipts .orca/state/receipts.json --base-sha <base> --final-sha <head> && orca-kernel scorecard --format markdown`

## 4. Closed-Loop Amdahl Scheduling & Atomic Wave Barriers
```bash
# Compile Amdahl Cost-Model wave schedule (Inline vs FanOutPods) using live AIMD W(t) + RFC 6298 RTO
orca-kernel schedule plan --repo . --contract .orca/state/contract.ir.json --domain llm-default

# Open EXACTLY-ONCE atomic countdown barrier & settle stages idempotently
orca-kernel barrier create --repo . --barrier-id wave-1 --wave 1 --tasks stage-a,stage-b --domain llm-default
orca-kernel barrier settle --task-id stage-a --idempotency-key idem-stage-a --passed true
orca-kernel barrier status --barrier-id wave-1
```

## 5. Plane-3 Ephemeral Pod Dispatch & Shift-Left RFC
```bash
# Shift-Left RFC Seam Check BEFORE parallel domain coding
orca-kernel audit-plan --repo . --rfc-contract .orca/state/contract.ir.json --out-dir .orca/state/rfc

# Compile attenuated Plane-3 Ephemeral Pod dispatch briefs for an entire wave
orca-kernel dispatch-spec \
  --repo . --db .orca/state/base.facts.db \
  --contract .orca/state/contract.ir.json --wave 1 \
  --domain llm-default --out-dir .orca/state/dispatch-w1
```

## 6. Zero-Touch Canonical Policy Sync (`PolicySyncing`), Mealy Driver & Bounded Goal Supervisor
```bash
# When `run start` emits `action_kind = "bootstrap_policy"` (`policy_syncing`):
#   1. @core reads `.orca/state/policy-facts.json` + raw docs -> writes `.orca/spec.ir.toml`
#   2. @audit cross-checks `.orca/spec.ir.toml` completeness against raw normative docs
#   3. TCB compiles deterministically (0 LLM):
orca-kernel policy compile --repo . --dossier-out .orca/state/policy-dossier.md
#   4. @ops publishes 1-Click `needs-you` card, pauses for Owner, then locks & advances:
orca-kernel policy lock --repo .
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> run advance --repo . --state bootstrapped

# Standard single-slice Mealy driver (zero workflow prose needed in prompt)
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> run start --repo . --intent "<slice>"
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> run next --repo .
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> run advance --repo . --state <next-state>

# Opt-in Bounded Closed-Loop Goal Supervisor (multi-milestone + Lyapunov/Oscillation breaker)
orca-kernel --ledger .orca/state/kernel.sqlite goal start --repo . --goal-id <id> --title "<title>" --milestones "slice-a,slice-b"
orca-kernel --ledger .orca/state/kernel.sqlite goal tick --repo . --goal-id <id> --findings .orca/state/findings.json
orca-kernel --ledger .orca/state/kernel.sqlite goal tick --repo . --goal-id <id> --passed --commit-sha <sha>
orca-kernel --ledger .orca/state/kernel.sqlite goal status --goal-id <id>
orca-kernel --ledger .orca/state/kernel.sqlite goal pause --goal-id <id> --reason "awaiting review"
orca-kernel --ledger .orca/state/kernel.sqlite goal resume --goal-id <id> --reset-stagnation
```
