---
name: workspace-lifecycle-ops
description: Kernel operations, durable WAL ledger integrity, CoW APFS/reflink slot maintenance, bot-pack governance, and OTel GenAI Scorecard reporting for orca-kernel v0.2.0.
---

# Kernel Ops & Governance Workflow (`@ops` | `orca-kernel v0.2.0`)

## Standard Loop
1. Verify durable ledger integrity (`orca-kernel verify-ledger`) and perform crash recovery (`orca-kernel recover`) when needed.
2. Manage CoW slots cleanly (`orca-kernel slot list` / `orca-kernel slot cleanup`), requiring Human Gate before destructive target-cache purges (`--purge-target`).
3. Validate native Orca bot packs (`orca-kernel validate-packs --dir ~/.orca/bots`) and inspect DTO schemas (`orca-kernel schema <kind>`).
4. Export final run telemetry via `orca-kernel scorecard --format markdown`.
