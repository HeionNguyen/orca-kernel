---
name: workspace-lifecycle-ops
description: Kernel Operations, Crash Recovery & Governance workflow for orca-kernel — SHA-256 ledger verification, <1s crash replay, OTel GenAI Scorecard, bot-pack lint, and Human-Gate-protected maintenance.
---

# Kernel Ops & Governance Workflow (`@ops` | `orca-kernel`)

## Standard Loop
1. Run `orca-kernel validate-packs --dir bot-packs` before any release or bot-pack installation.
2. Run `orca-kernel verify-ledger` and `orca-kernel recover` after any interrupted run or host crash.
3. Publish 1-page OTel GenAI `orca-kernel scorecard --format markdown` (`0` spurious wakeups, `0` tool crashes, `> 95%` MCP adherence).
4. Request an action-hash-bound Human Gate before executing any destructive state cleanup.
