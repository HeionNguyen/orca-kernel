# SRE & Governance Reference (`@ops`)

## 1. Ledger Hash-Chain Audit & Crash Recovery
```bash
orca-kernel --ledger .orca/state/kernel.sqlite verify-ledger
orca-kernel --ledger .orca/state/kernel.sqlite recover
```

## 2. Out-of-Band Policy Governance & 5-Axiom Bot-Pack Health
```bash
orca-kernel policy readiness --repo .
orca-kernel validate-packs --dir ~/.orca/kernel/packs
orca-kernel sync-bots
orca-kernel doctor --repo . --format text
```

## 3. OTel GenAI SLO Scorecard & Slot Hygiene
```bash
orca-kernel \
  --ledger .orca/state/kernel.sqlite \
  --run-id <run-id> \
  --trace .orca/state/otel.jsonl \
  scorecard --format markdown

orca-kernel slot list --state-dir .orca/state
orca-kernel slot cleanup --state-dir .orca/state --slot-id <slot-id>
# Irreversible target-cache purge (requires explicit Human Gate approval):
orca-kernel slot cleanup --state-dir .orca/state --slot-id <slot-id> --purge-target
```

## 4. Closed-Loop AIMD & RFC 6298 Calibration
```bash
# Inspect active AIMD concurrency window W(t) & RFC 6298 SRTT/RTTVAR/RTO
orca-kernel schedule status --repo . --domain llm-default

# Feed measured wave outcome & latency into durable closed-loop controller
orca-kernel schedule feedback --repo . --domain llm-default --outcome clean --observed-ms 42000
orca-kernel schedule feedback --repo . --domain llm-default --outcome quota_429

# Active SRE closed-loop calibration directly from kernel.sqlite + otel.jsonl
orca-kernel \
  --ledger .orca/state/kernel.sqlite \
  --run-id <run-id> \
  --trace .orca/state/otel.jsonl \
  calibrate --repo . --domain llm-default --apply --out .orca/state/calibration.json
```

## 5. 1-Click Policy Ratification, Shadow Restore, Delivery Saga & 3-Tier Lease GC
```bash
# Publish 1-page Policy Dossier onto native `needs-you` Owner approval card
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> \
  adapter orca publish-gate --item <item-id> --dossier .orca/state/policy-dossier.md \
  --question "Approve & lock canonical policy?"

# After Owner clicks Approve: lock policy, update `.git/info/exclude`, and mirror shadow backup
orca-kernel policy lock --repo .
orca-kernel policy check --repo .

# Disaster recovery after accidental `git clean -fdx`
orca-kernel policy restore --repo .

# Local-first reversible delivery onto an isolated branch with Crypto Trailers & PR Verification Dossier
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> \
  deliver prepare --repo . --evidence .orca/state/evidence.json --out-dossier .orca/state/dossier.md

# Owner Human Gate approval + capability-gated idempotent GitHub Delivery Saga
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> \
  deliver approve-gate --gate-id <gate-id> --action-name deliver_publish --action-hash <hash> --decided-by <owner>
orca-kernel --ledger .orca/state/kernel.sqlite --run-id <run-id> \
  deliver publish --repo . --evidence .orca/state/evidence.json --gate-id <gate-id> --check-ci

# 3-Tier Lease-Based Garbage Collection (`safe` preserves warm Cargo targets & ledger)
orca-kernel --ledger .orca/state/kernel.sqlite gc --repo . --state-dir .orca/state --tier safe
orca-kernel --ledger .orca/state/kernel.sqlite gc --repo . --state-dir .orca/state --tier retention
# Irreversible target-cache purge (requires approved Human Gate):
orca-kernel --ledger .orca/state/kernel.sqlite gc --repo . --state-dir .orca/state --tier destructive --gate-id <gate-id>
```
