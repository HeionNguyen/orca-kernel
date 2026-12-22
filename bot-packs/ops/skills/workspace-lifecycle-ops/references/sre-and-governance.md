# SRE & Governance Reference (`@ops`)

## 1. Ledger Hash-Chain Audit & Crash Recovery
```bash
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite verify-ledger
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite recover
```

## 2. Policy-as-Data & 5-Axiom Bot-Pack Governance
```bash
orca-kernel schema policy --example
orca-kernel init-policy --repo . --preset neutral
orca-kernel validate-packs --dir ~/.orca/bots
# Optional repo-specific policy axiom check:
orca-kernel --policy .orca/policy.toml validate-packs --dir ~/.orca/bots
```

## 3. OTel GenAI SLO Scorecard & Slot Hygiene
```bash
orca-kernel \
  --ledger .orca-nextgen-state/kernel.sqlite \
  --run-id <run-id> \
  --trace .orca-nextgen-state/otel.jsonl \
  scorecard --format markdown

orca-kernel slot list --state-dir .orca-nextgen-state
orca-kernel slot cleanup --state-dir .orca-nextgen-state --slot-id <slot-id>
# Irreversible target-cache purge (requires explicit Human Gate approval):
orca-kernel slot cleanup --state-dir .orca-nextgen-state --slot-id <slot-id> --purge-target
```

## 4. Closed-Loop AIMD & RFC 6298 Calibration (`v0.5.0`)
```bash
# Inspect active AIMD concurrency window W(t) & RFC 6298 SRTT/RTTVAR/RTO
orca-kernel schedule status --repo . --domain llm-default

# Feed measured wave outcome & latency into durable closed-loop controller
orca-kernel schedule feedback --repo . --domain llm-default --outcome clean --observed-ms 42000
orca-kernel schedule feedback --repo . --domain llm-default --outcome quota_429

# Active SRE closed-loop calibration directly from kernel.sqlite + otel.jsonl (`v0.6.0`)
orca-kernel \
  --ledger .orca-nextgen-state/kernel.sqlite \
  --run-id <run-id> \
  --trace .orca-nextgen-state/otel.jsonl \
  calibrate --repo . --domain llm-default --apply --out .orca-nextgen-state/calibration.json
```

## 5. Policy Drift Lock, Local/GitHub Delivery Saga & 3-Tier Lease GC (`v0.7.0`)
```bash
# Stamp and verify cryptographic policy lockfile (`.orca/policy.lock`)
orca-kernel policy lock --repo .
orca-kernel policy check --repo .

# Local-first reversible delivery onto an isolated branch with Crypto Trailers & PR Verification Dossier
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite --run-id <run-id> \
  deliver prepare --repo . --evidence .orca-nextgen-state/evidence.json --out-dossier .orca-nextgen-state/dossier.md

# Owner Human Gate approval + capability-gated idempotent GitHub Delivery Saga
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite --run-id <run-id> \
  deliver approve-gate --gate-id <gate-id> --action-name deliver_publish --action-hash <hash> --decided-by <owner>
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite --run-id <run-id> \
  deliver publish --repo . --evidence .orca-nextgen-state/evidence.json --gate-id <gate-id> --check-ci

# 3-Tier Lease-Based Garbage Collection (`safe` preserves warm Cargo targets & ledger)
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite gc --repo . --state-dir .orca-nextgen-state --tier safe
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite gc --repo . --state-dir .orca-nextgen-state --tier retention
# Irreversible target-cache purge (requires approved Human Gate):
orca-kernel --ledger .orca-nextgen-state/kernel.sqlite gc --repo . --state-dir .orca-nextgen-state --tier destructive --gate-id <gate-id>
```
