use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use orca_engine::{KernelEngine, update_rfc6298_rto};
use orca_types::{
    BudgetPolicy, CalibrationProfile, FaultClass, FeedbackSignal, OrcaError, OrcaResult, OtelSpan,
    RunScorecard, SloStatus, TaskStatus, now_epoch_ms, sha256_str,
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

    /// Records a Push Capsule projection span evaluated against the active policy's line & token budgets.
    #[allow(clippy::too_many_arguments)]
    pub fn record_capsule_span(
        &self,
        run_id: &str,
        task_id: &str,
        stage_id: &str,
        total_lines: usize,
        max_lines_budget: usize,
        estimated_tokens: u64,
        token_budget: usize,
        elided_semantic_units: usize,
    ) -> OrcaResult<()> {
        let now = now_epoch_ms();
        let over_lines = total_lines > max_lines_budget;
        let over_tokens = estimated_tokens > token_budget as u64;
        let truncated = over_lines || over_tokens;
        let mut attributes = BTreeMap::new();
        attributes.insert("gen_ai.operation.name".to_string(), "project_capsule".to_string());
        attributes.insert("orca.stage_id".to_string(), stage_id.to_string());
        attributes.insert("orca.capsule.lines".to_string(), total_lines.to_string());
        attributes.insert("orca.capsule.line_budget".to_string(), max_lines_budget.to_string());
        attributes.insert("orca.capsule.token_budget".to_string(), token_budget.to_string());
        attributes.insert(
            "orca.capsule.elided_units".to_string(),
            elided_semantic_units.to_string(),
        );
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
                Some(format!(
                    "capsule exceeded policy budget ({total_lines}/{max_lines_budget}L, {estimated_tokens}/{token_budget} tokens)"
                ))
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

/// Active SRE Closed-Loop Calibration: computes empirical SLO telemetry (`p50`/`p95` latency,
/// tool adherence, error rate, quota pressure) from `kernel.sqlite` + `otel.jsonl` and optionally closes
/// the feedback loop directly into `KernelEngine::record_scheduler_feedback` (`AIMD` + `RFC 6298 RTO`).
pub fn compute_calibration_profile(
    run_id: &str,
    domain: &str,
    engine: &KernelEngine,
    trace_path: Option<&Path>,
    budgets: &BudgetPolicy,
    apply_feedback: bool,
) -> OrcaResult<CalibrationProfile> {
    let scorecard = compute_scorecard(run_id, engine, trace_path)?;
    let spans = match trace_path {
        Some(p) => read_otel_spans(p)?,
        None => Vec::new(),
    };
    let mut durations: Vec<u64> = spans
        .iter()
        .filter(|s| s.run_id == run_id && s.end_time_ms >= s.start_time_ms)
        .map(|s| u64::try_from(s.end_time_ms - s.start_time_ms).unwrap_or(0))
        .collect();
    durations.sort_unstable();

    let p50_span_ms = percentile_u64(&durations, 50);
    let p95_span_ms = percentile_u64(&durations, 95);
    let error_rate_bps = (scorecard.error_spans.saturating_mul(10_000))
        .checked_div(scorecard.total_spans)
        .map_or(0, |v| u32::try_from(v).unwrap_or(10_000));

    let current_snap = engine.get_scheduler_domain_state(domain, budgets)?;
    let mut sre_findings = Vec::new();

    if !scorecard.event_chain_valid {
        sre_findings.push("CRITICAL: SQLite WAL SHA-256 event hash chain verification failed".to_string());
    }
    if scorecard.crash_count > 0 {
        sre_findings.push(format!(
            "CRITICAL: {} fatal crash event(s) observed in run '{run_id}'",
            scorecard.crash_count
        ));
    }
    if scorecard.spurious_wakeups > 0 {
        sre_findings.push(format!(
            "CRITICAL: {} spurious barrier wakeup(s) detected",
            scorecard.spurious_wakeups
        ));
    }
    if scorecard.quota_429_events > 0 || scorecard.usage_limit_collapses > 0 {
        sre_findings.push(format!(
            "DEGRADED: quota pressure detected (429_events={}, collapses={}) -> AIMD multiplicative decrease recommended",
            scorecard.quota_429_events, scorecard.usage_limit_collapses
        ));
    }
    if scorecard.tool_adherence_bps < budgets.slo_min_tool_adherence_bps {
        sre_findings.push(format!(
            "DEGRADED: semantic tool adherence {:.2}% is below {:.2}% SLO ({} raw fallbacks)",
            f64::from(scorecard.tool_adherence_bps) / 100.0,
            f64::from(budgets.slo_min_tool_adherence_bps) / 100.0,
            scorecard.raw_fallback_calls
        ));
    }
    if scorecard.capsule_truncation_events > 0 {
        sre_findings.push(format!(
            "DEGRADED: {} capsule truncation event(s) observed — consider adjusting BudgetPolicy model_context_tokens",
            scorecard.capsule_truncation_events
        ));
    }
    if error_rate_bps > budgets.slo_max_error_rate_bps {
        sre_findings.push(format!(
            "DEGRADED: span error rate {:.2}% exceeds {:.2}% SLO",
            f64::from(error_rate_bps) / 100.0,
            f64::from(budgets.slo_max_error_rate_bps) / 100.0
        ));
    }
    if p95_span_ms > current_snap.rto.rto_ms {
        sre_findings.push(format!(
            "DEGRADED: P95 span latency ({p95_span_ms}ms) exceeded active RTO ({}ms) -> congestion backoff + RTO expansion",
            current_snap.rto.rto_ms
        ));
    }

    let slo_status = if !scorecard.event_chain_valid
        || scorecard.crash_count > 0
        || scorecard.spurious_wakeups > 0
        || scorecard.usage_limit_collapses > 0
    {
        SloStatus::Critical
    } else if !sre_findings.is_empty() {
        SloStatus::Degraded
    } else {
        SloStatus::Healthy
    };

    let recommended_signal = if scorecard.quota_429_events > 0 || scorecard.usage_limit_collapses > 0
    {
        FeedbackSignal::Quota429
    } else if error_rate_bps > budgets.slo_congestion_error_rate_bps
        || p95_span_ms > current_snap.rto.rto_ms
    {
        FeedbackSignal::QueueCongestion
    } else {
        FeedbackSignal::CleanWave
    };

    let recommended_observed_ms = if p95_span_ms > 0 {
        Some(p95_span_ms)
    } else {
        None
    };

    let now = now_epoch_ms();
    let (resulting_aimd_cap, resulting_rto_ms) = if apply_feedback {
        engine.ensure_run(run_id, "calibrated")?;
        let updated = engine.record_scheduler_feedback(
            run_id,
            domain,
            recommended_signal,
            recommended_observed_ms,
            budgets,
            now,
        )?;
        (updated.capacity.current_cap, updated.rto.rto_ms)
    } else {
        let sim_cap = match recommended_signal {
            FeedbackSignal::CleanWave => current_snap
                .capacity
                .current_cap
                .saturating_add(1)
                .min(current_snap.capacity.max_cap)
                .max(1),
            FeedbackSignal::Quota429 | FeedbackSignal::QueueCongestion => {
                (current_snap.capacity.current_cap / 2).max(1)
            }
        };
        let sim_rto = match recommended_observed_ms {
            Some(obs) => update_rfc6298_rto(&current_snap.rto, obs, now).rto_ms,
            None => current_snap.rto.rto_ms,
        };
        (sim_cap, sim_rto)
    };

    let markdown_summary = format!(
        "# Active SRE Calibration Profile — `{run_id}` (domain `{domain}`)\n\
         - **SLO Status:** `{slo_status:?}` | **Ledger Valid:** `{}` | **Applied to Ledger:** `{apply_feedback}`\n\
         - **Telemetry:** `spans={}` | `p50={p50_span_ms}ms` | `p95={p95_span_ms}ms` | `error_rate={:.2}%` | `tool_adherence={:.2}%`\n\
         - **Closed-Loop Action:** `signal={recommended_signal:?}` | `resulting_aimd_cap={resulting_aimd_cap}` | `resulting_rto_ms={resulting_rto_ms}`\n\
         - **Findings:** {}",
        scorecard.event_chain_valid,
        scorecard.total_spans,
        f64::from(error_rate_bps) / 100.0,
        f64::from(scorecard.tool_adherence_bps) / 100.0,
        if sre_findings.is_empty() {
            "none (all SLOs within budget)".to_string()
        } else {
            sre_findings.join("; ")
        }
    );

    Ok(CalibrationProfile {
        run_id: run_id.to_string(),
        domain: domain.to_string(),
        slo_status,
        event_chain_valid: scorecard.event_chain_valid,
        total_spans: scorecard.total_spans,
        tool_adherence_bps: scorecard.tool_adherence_bps,
        error_rate_bps,
        p50_span_ms,
        p95_span_ms,
        quota_429_events: scorecard.quota_429_events,
        raw_fallback_calls: scorecard.raw_fallback_calls,
        capsule_truncation_events: scorecard.capsule_truncation_events,
        recommended_signal,
        recommended_observed_ms,
        resulting_aimd_cap,
        resulting_rto_ms,
        applied_to_ledger: apply_feedback,
        sre_findings,
        markdown_summary,
    })
}

fn percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1)).saturating_mul(pct) / 100;
    sorted.get(idx).copied().unwrap_or(0)
}
