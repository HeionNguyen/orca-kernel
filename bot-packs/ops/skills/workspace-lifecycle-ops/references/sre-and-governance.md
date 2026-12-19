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
