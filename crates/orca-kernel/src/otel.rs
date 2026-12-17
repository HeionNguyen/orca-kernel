use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use orca_engine::KernelEngine;
use orca_types::{
    FaultClass, MAX_PUSH_CAPSULE_LINES, OrcaError, OrcaResult, OtelSpan, RunScorecard, TaskStatus,
    now_epoch_ms, sha256_str,
};

/// Thread-safe append-only OpenTelemetry GenAI (`gen_ai.*` v1.37+) JSONL trace sink.
#[derive(Clone)]
pub struct OtelTraceWriter {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl OtelTraceWriter {
    pub fn new(path: impl AsRef<Path>) -> OrcaResult<Self> {
        let p = path.as_ref().to_path_buf();
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if !p.exists() {
            fs::write(&p, "")?;
        }
        Ok(Self {
            path: p,
            lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a single `OtelSpan` as one newline-delimited JSON object.
    pub fn record_span(&self, span: &OtelSpan) -> OrcaResult<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| OrcaError::Internal("otel writer mutex poisoned".to_string()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(span)?;
        writeln!(file, "{line}")?;
        Ok(())
    }

    /// Records a standard OCap MCP `gen_ai.tool.call` span with GenAI semantic conventions.
    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_span(
        &self,
        run_id: &str,
        task_id: &str,
        role: &str,
        tool_name: &str,
        start_time_ms: i64,
        status_ok: bool,
        guard_blocked: Option<&str>,
        error_message: Option<String>,
    ) -> OrcaResult<()> {
        let end_time_ms = now_epoch_ms().max(start_time_ms);
        let mut attributes = BTreeMap::new();
        attributes.insert("gen_ai.operation.name".to_string(), "execute_tool".to_string());
        attributes.insert("gen_ai.tool.name".to_string(), tool_name.to_string());
        attributes.insert("orca.tool.channel".to_string(), "standard_mcp".to_string());
        attributes.insert("orca.role".to_string(), role.to_string());
        if let Some(guard) = guard_blocked {
            attributes.insert("orca.guard.blocked".to_string(), guard.to_string());
        } else if !status_ok {
            attributes.insert("orca.tool.crashed".to_string(), "true".to_string());
        }

        let span = OtelSpan {
            trace_id: sha256_str(&format!("trace:{run_id}"))[..32].to_string(),
            span_id: sha256_str(&format!("span:{run_id}:{task_id}:{tool_name}:{end_time_ms}"))[..16]
                .to_string(),
            parent_span_id: None,
            name: format!("gen_ai.tool.{tool_name}"),
            run_id: run_id.to_string(),
            task_id: Some(task_id.to_string()),
            role: Some(role.to_string()),
            start_time_ms,
            end_time_ms,
            status_ok,
            error_message,
            attributes,
        };
        self.record_span(&span)
    }

    /// Records a Push Capsule projection span, flagging truncation if `total_lines > MAX_PUSH_CAPSULE_LINES`.
    pub fn record_capsule_span(
        &self,
        run_id: &str,
        task_id: &str,
        stage_id: &str,
        total_lines: usize,
        estimated_tokens: u64,
    ) -> OrcaResult<()> {
        let now = now_epoch_ms();
        let truncated = total_lines > MAX_PUSH_CAPSULE_LINES;
        let mut attributes = BTreeMap::new();
        attributes.insert("gen_ai.operation.name".to_string(), "project_capsule".to_string());
        attributes.insert("orca.stage_id".to_string(), stage_id.to_string());
        attributes.insert("orca.capsule.lines".to_string(), total_lines.to_string());
        attributes.insert("orca.capsule.truncated".to_string(), truncated.to_string());
        attributes.insert(
            "gen_ai.usage.input_tokens".to_string(),
            estimated_tokens.to_string(),
        );

        let span = OtelSpan {
            trace_id: sha256_str(&format!("trace:{run_id}"))[..32].to_string(),
            span_id: sha256_str(&format!("cap:{run_id}:{stage_id}:{now}"))[..16].to_string(),
            parent_span_id: None,
            name: "orca.capsule.project".to_string(),
            run_id: run_id.to_string(),
            task_id: Some(task_id.to_string()),
            role: Some("planner".to_string()),
            start_time_ms: now,
            end_time_ms: now,
            status_ok: !truncated,
            error_message: if truncated {
                Some(format!("capsule exceeded {MAX_PUSH_CAPSULE_LINES}L"))
            } else {
                None
            },
            attributes,
        };
        self.record_span(&span)
    }

    /// Records a Selective Tier C formal verification span (`verified` / `downgraded` / `skipped_non_p0` / `failed`).
    pub fn record_tier_c_span(
        &self,
        run_id: &str,
        crate_name: &str,
        tool: &str,
        status: &str,
        ok: bool,
    ) -> OrcaResult<()> {
        let now = now_epoch_ms();
        let mut attributes = BTreeMap::new();
        attributes.insert("gen_ai.operation.name".to_string(), "tier_c_formal".to_string());
        attributes.insert("orca.crate".to_string(), crate_name.to_string());
        attributes.insert("orca.tier_c.tool".to_string(), tool.to_string());
        attributes.insert("orca.tier_c.status".to_string(), status.to_string());

        let span = OtelSpan {
            trace_id: sha256_str(&format!("trace:{run_id}"))[..32].to_string(),
            span_id: sha256_str(&format!("tierc:{run_id}:{crate_name}:{tool}:{now}"))[..16]
                .to_string(),
            parent_span_id: None,
            name: format!("orca.tier_c.{tool}"),
            run_id: run_id.to_string(),
            task_id: None,
            role: Some("verifier".to_string()),
            start_time_ms: now,
            end_time_ms: now,
            status_ok: ok,
            error_message: None,
            attributes,
        };
        self.record_span(&span)
    }

    /// Records an observed raw fallback tool invocation (e.g. raw `read_file` / raw `bash`) for adherence tracking.
    pub fn record_raw_fallback_span(
        &self,
        run_id: &str,
        task_id: &str,
        role: &str,
        raw_tool_name: &str,
    ) -> OrcaResult<()> {
        let now = now_epoch_ms();
        let mut attributes = BTreeMap::new();
        attributes.insert("gen_ai.operation.name".to_string(), "execute_tool".to_string());
        attributes.insert("gen_ai.tool.name".to_string(), raw_tool_name.to_string());
        attributes.insert("orca.tool.channel".to_string(), "raw_fallback".to_string());
        attributes.insert("orca.role".to_string(), role.to_string());

        let span = OtelSpan {
            trace_id: sha256_str(&format!("trace:{run_id}"))[..32].to_string(),
            span_id: sha256_str(&format!("raw:{run_id}:{task_id}:{raw_tool_name}:{now}"))[..16]
                .to_string(),
            parent_span_id: None,
            name: format!("gen_ai.tool.raw.{raw_tool_name}"),
            run_id: run_id.to_string(),
            task_id: Some(task_id.to_string()),
            role: Some(role.to_string()),
            start_time_ms: now,
            end_time_ms: now,
            status_ok: true,
            error_message: None,
            attributes,
        };
        self.record_span(&span)
    }
}

/// Reads all `OtelSpan` records from a JSONL file.
pub fn read_otel_spans(path: &Path) -> OrcaResult<Vec<OtelSpan>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(path)?;
    let mut spans = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let span: OtelSpan = serde_json::from_str(trimmed)?;
        spans.push(span);
    }
    Ok(spans)
}

/// Computes a deterministic 1-page OpenTelemetry GenAI `RunScorecard` combining `kernel.sqlite` + `otel.jsonl`.
pub fn compute_scorecard(
    run_id: &str,
    engine: &KernelEngine,
    trace_path: Option<&Path>,
) -> OrcaResult<RunScorecard> {
    let event_chain_valid = engine.verify_event_hash_chain()?;
    let events = engine.list_events(run_id)?;
    let tasks = engine.list_tasks_for_run(run_id)?;
    let barriers = engine.list_barriers_for_run(run_id)?;

    let mut passed_tasks = 0u64;
    let mut failed_tasks = 0u64;
    let mut contract_rejected_tasks = 0u64;
    let mut usage_limit_collapses = 0u64;
    for t in &tasks {
        match t.status {
            TaskStatus::Passed => passed_tasks += 1,
            TaskStatus::Failed => {
                failed_tasks += 1;
                if t.last_fault == Some(FaultClass::TransientQuota) {
                    usage_limit_collapses += 1;
                }
            }
            TaskStatus::ContractRejected => contract_rejected_tasks += 1,
            _ => {}
        }
    }

    let fired_barriers = barriers
        .iter()
        .filter(|b| b.status == orca_types::BarrierStatus::Fired)
        .count() as u64;

    let mut barrier_fire_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut quota_429_events = 0u64;
    let mut crash_count = 0u64;
    for ev in &events {
        match ev.event_type.as_str() {
            "barrier_fired" => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.payload_json)
                    && let Some(bid) = v.get("barrier_id").and_then(|x| x.as_str())
                {
                    *barrier_fire_counts.entry(bid.to_string()).or_default() += 1;
                }
            }
            "fault_transient_quota" => quota_429_events += 1,
            "fault_fatal" => crash_count += 1,
            _ => {}
        }
    }

    let mut spurious_wakeups = 0u64;
    for count in barrier_fire_counts.values() {
        if *count > 1 {
            spurious_wakeups += *count - 1;
        }
    }

    let spans = match trace_path {
        Some(p) => read_otel_spans(p)?,
        None => Vec::new(),
    };
    let run_spans: Vec<&OtelSpan> = spans.iter().filter(|s| s.run_id == run_id).collect();
    let mut error_spans = 0u64;
    let mut guard_blocks = 0u64;
    let mut standard_mcp_calls = 0u64;
    let mut raw_fallback_calls = 0u64;
    let mut capsule_truncation_events = 0u64;
    let mut tool_crash_count = 0u64;
    let mut tier_c_verified_count = 0u64;
    let mut tier_c_downgraded_count = 0u64;
    let mut tokens_estimated_total = 0u64;
    let mut tool_calls_by_name: BTreeMap<String, u64> = BTreeMap::new();

    for s in &run_spans {
        if !s.status_ok {
            error_spans += 1;
        }
        if s.attributes.contains_key("orca.guard.blocked") {
            guard_blocks += 1;
        }
        if s.attributes.get("orca.tool.crashed").map(String::as_str) == Some("true") {
            tool_crash_count += 1;
        }
        if s.attributes
            .get("orca.capsule.truncated")
            .map(String::as_str)
            == Some("true")
        {
            capsule_truncation_events += 1;
        }
        match s.attributes.get("orca.tool.channel").map(String::as_str) {
            Some("standard_mcp") => standard_mcp_calls += 1,
            Some("raw_fallback") => raw_fallback_calls += 1,
            _ => {
                if s.attributes.contains_key("gen_ai.tool.name") {
                    standard_mcp_calls += 1;
                }
            }
        }
        match s.attributes.get("orca.tier_c.status").map(String::as_str) {
            Some("verified") => tier_c_verified_count += 1,
            Some("downgraded_unavailable") => tier_c_downgraded_count += 1,
            _ => {}
        }
        if let Some(tok_str) = s.attributes.get("gen_ai.usage.input_tokens")
            && let Ok(v) = tok_str.parse::<u64>()
        {
            tokens_estimated_total = tokens_estimated_total.saturating_add(v);
        }
        if let Some(tok_str) = s.attributes.get("gen_ai.usage.output_tokens")
            && let Ok(v) = tok_str.parse::<u64>()
        {
            tokens_estimated_total = tokens_estimated_total.saturating_add(v);
        }
        if let Some(tool) = s.attributes.get("gen_ai.tool.name") {
            *tool_calls_by_name.entry(tool.clone()).or_default() += 1;
        }
    }

    let total_tool_calls = standard_mcp_calls + raw_fallback_calls;
    let tool_adherence_bps = (standard_mcp_calls * 10_000)
        .checked_div(total_tool_calls)
        .map_or(10_000, |v| v as u32);

    let markdown_summary = format!(
        "# OpenTelemetry GenAI Run Scorecard — `{run_id}`\n\
         - **Ledger Chain Valid:** `{event_chain_valid}` (`{}` events)\n\
         - **Tasks:** `{passed_tasks}/{}` passed (`{failed_tasks}` failed, `{contract_rejected_tasks}` contract rejected)\n\
         - **Barriers:** `{fired_barriers}/{}` fired | **Spurious Wakeups:** `{spurious_wakeups}`\n\
         - **MCP Tool Adherence:** `{:.2}%` (`{standard_mcp_calls}` standard / `{raw_fallback_calls}` raw fallback)\n\
         - **Reliability:** `tool_crash_count={tool_crash_count}`, `capsule_truncation_events={capsule_truncation_events}`, `quota_429_events={quota_429_events}`, `usage_limit_collapses={usage_limit_collapses}`, `crash_count={crash_count}`\n\
         - **Security Guards:** `{guard_blocks}` blocked attempts | **Tier C Formal:** `{tier_c_verified_count}` verified, `{tier_c_downgraded_count}` downgraded\n\
         - **Estimated Tokens:** `{tokens_estimated_total}`",
        events.len(),
        tasks.len(),
        barriers.len(),
        f64::from(tool_adherence_bps) / 100.0
    );

    Ok(RunScorecard {
        run_id: run_id.to_string(),
        total_events: events.len() as u64,
        event_chain_valid,
        total_tasks: tasks.len() as u64,
        passed_tasks,
        failed_tasks,
        contract_rejected_tasks,
        total_barriers: barriers.len() as u64,
        fired_barriers,
        spurious_wakeups,
        total_spans: run_spans.len() as u64,
        error_spans,
        guard_blocks,
        quota_429_events,
        usage_limit_collapses,
        standard_mcp_calls,
        raw_fallback_calls,
        tool_adherence_bps,
        capsule_truncation_events,
        tool_crash_count,
        tier_c_verified_count,
        tier_c_downgraded_count,
        tokens_estimated_total,
        tool_calls_by_name,
        crash_count,
        markdown_summary,
    })
}
