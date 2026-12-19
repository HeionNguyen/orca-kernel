use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// OpenTelemetry GenAI (`gen_ai.*` v1.37+) structured span serialized to JSONL trace sinks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OtelSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub run_id: String,
    pub task_id: Option<String>,
    pub role: Option<String>,
    pub start_time_ms: i64,
    pub end_time_ms: i64,
    pub status_ok: bool,
    pub error_message: Option<String>,
    pub attributes: BTreeMap<String, String>,
}

/// Deterministic 1-page OpenTelemetry GenAI `RunScorecard` aggregated from `kernel.sqlite` + `otel.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunScorecard {
    pub run_id: String,
    pub total_events: u64,
    pub event_chain_valid: bool,
    pub total_tasks: u64,
    pub passed_tasks: u64,
    pub failed_tasks: u64,
    pub contract_rejected_tasks: u64,
    pub total_barriers: u64,
    pub fired_barriers: u64,
    pub spurious_wakeups: u64,
    pub total_spans: u64,
    pub error_spans: u64,
    pub guard_blocks: u64,
    pub quota_429_events: u64,
    pub usage_limit_collapses: u64,
    pub standard_mcp_calls: u64,
    pub raw_fallback_calls: u64,
    /// MCP tool adherence ratio in basis points (`0..=10000`, where `9500` = `95.00%`).
    pub tool_adherence_bps: u32,
    pub capsule_truncation_events: u64,
    pub tool_crash_count: u64,
    pub tier_c_verified_count: u64,
    pub tier_c_downgraded_count: u64,
    pub tokens_estimated_total: u64,
    pub tool_calls_by_name: BTreeMap<String, u64>,
    pub crash_count: u64,
    pub markdown_summary: String,
}

/// Active SRE Service-Level Objective health status derived from `kernel.sqlite` + `otel.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SloStatus {
    Healthy,
    Degraded,
    Critical,
}

/// Closed-loop Active SRE Calibration Profile computed by `orca-kernel calibrate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CalibrationProfile {
    pub run_id: String,
    pub domain: String,
    pub slo_status: SloStatus,
    pub event_chain_valid: bool,
    pub total_spans: u64,
    pub tool_adherence_bps: u32,
    pub error_rate_bps: u32,
    pub p50_span_ms: u64,
    pub p95_span_ms: u64,
    pub quota_429_events: u64,
    pub raw_fallback_calls: u64,
    pub capsule_truncation_events: u64,
    pub recommended_signal: crate::execution::FeedbackSignal,
    pub recommended_observed_ms: Option<u64>,
    pub resulting_aimd_cap: u32,
    pub resulting_rto_ms: u64,
    pub applied_to_ledger: bool,
    pub sre_findings: Vec<String>,
    pub markdown_summary: String,
}
