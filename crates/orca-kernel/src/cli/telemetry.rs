use std::path::PathBuf;

use orca_engine::KernelEngine;
use orca_kernel::otel::OtelTraceWriter;
use orca_types::{DEFAULT_RUN_ID, now_epoch_ms};

/// Optional stateful CLI telemetry context populated from global `--ledger` / `--run-id` / `--trace`.
#[derive(Debug, Clone)]
pub struct CliTelemetry {
    pub ledger: Option<PathBuf>,
    pub run_id: String,
    pub trace: Option<PathBuf>,
}

impl CliTelemetry {
    pub fn new(ledger: Option<PathBuf>, run_id: Option<String>, trace: Option<PathBuf>) -> Self {
        Self {
            ledger,
            run_id: run_id.unwrap_or_else(|| DEFAULT_RUN_ID.to_string()),
            trace,
        }
    }

    pub fn record_cli_call(
        &self,
        subcommand: &str,
        started_ms: i64,
        status_ok: bool,
        error_message: Option<&str>,
    ) {
        let duration_ms = now_epoch_ms().saturating_sub(started_ms).max(0);
        if let Some(ledger_path) = &self.ledger
            && let Ok(engine) = KernelEngine::open(ledger_path)
        {
            let payload = serde_json::json!({
                "subcommand": subcommand,
                "status_ok": status_ok,
                "duration_ms": duration_ms,
                "error": error_message,
            });
            let _ = engine.append_custom_event(
                &self.run_id,
                "cli_command",
                None,
                &payload.to_string(),
            );
        }
        if let Some(trace_path) = &self.trace
            && let Ok(writer) = OtelTraceWriter::new(trace_path)
        {
            let _ = writer.record_tool_span(
                &self.run_id,
                subcommand,
                "cli",
                subcommand,
                started_ms,
                status_ok,
                None,
                error_message.map(str::to_string),
            );
        }
    }

    pub fn record_capsule(
        &self,
        stage_id: &str,
        total_lines: usize,
        max_lines_budget: usize,
        estimated_tokens: u64,
        token_budget: usize,
        elided_semantic_units: usize,
    ) {
        if let Some(ledger_path) = &self.ledger
            && let Ok(engine) = KernelEngine::open(ledger_path)
        {
            let payload = serde_json::json!({
                "stage_id": stage_id,
                "total_lines": total_lines,
                "max_lines_budget": max_lines_budget,
                "estimated_tokens": estimated_tokens,
                "token_budget": token_budget,
                "elided_semantic_units": elided_semantic_units,
            });
            let _ = engine.append_custom_event(
                &self.run_id,
                "capsule_projected",
                None,
                &payload.to_string(),
            );
        }
        if let Some(trace_path) = &self.trace
            && let Ok(writer) = OtelTraceWriter::new(trace_path)
        {
            let _ = writer.record_capsule_span(
                &self.run_id,
                stage_id,
                stage_id,
                total_lines,
                max_lines_budget,
                estimated_tokens,
                token_budget,
                elided_semantic_units,
            );
        }
    }

    pub fn record_tier_c(&self, crate_name: &str, tool: &str, status: &str, ok: bool) {
        if let Some(ledger_path) = &self.ledger
            && let Ok(engine) = KernelEngine::open(ledger_path)
        {
            let payload = serde_json::json!({
                "crate_name": crate_name,
                "tool": tool,
                "status": status,
                "ok": ok,
            });
            let _ = engine.append_custom_event(
                &self.run_id,
                "tier_c_checked",
                None,
                &payload.to_string(),
            );
        }
        if let Some(trace_path) = &self.trace
            && let Ok(writer) = OtelTraceWriter::new(trace_path)
        {
            let _ = writer.record_tier_c_span(&self.run_id, crate_name, tool, status, ok);
        }
    }
}
