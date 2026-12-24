pub(super) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS runs (
    run_id          TEXT PRIMARY KEY,
    contract_hash   TEXT NOT NULL,
    status          TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    idempotency_key TEXT UNIQUE,
    payload_json    TEXT NOT NULL,
    payload_hash    TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    event_hash      TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS barriers (
    barrier_id      TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL,
    wave_index      INTEGER NOT NULL,
    expected_count  INTEGER NOT NULL,
    settled_count   INTEGER NOT NULL DEFAULT 0,
    passed_count    INTEGER NOT NULL DEFAULT 0,
    failed_count    INTEGER NOT NULL DEFAULT 0,
    policy          TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open',
    created_at_ms   INTEGER NOT NULL,
    fired_at_ms     INTEGER
);

CREATE TABLE IF NOT EXISTS capacity_domains (
    domain          TEXT PRIMARY KEY,
    max_cap         INTEGER NOT NULL,
    current_cap     INTEGER NOT NULL,
    in_flight       INTEGER NOT NULL DEFAULT 0,
    consecutive_ok  INTEGER NOT NULL DEFAULT 0,
    consecutive_429 INTEGER NOT NULL DEFAULT 0,
    cooldown_until_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS adaptive_rto (
    domain          TEXT PRIMARY KEY,
    sample_count    INTEGER NOT NULL DEFAULT 0,
    srtt_ms         INTEGER NOT NULL DEFAULT 0,
    rttvar_ms       INTEGER NOT NULL DEFAULT 0,
    rto_ms          INTEGER NOT NULL,
    min_rto_ms      INTEGER NOT NULL,
    max_rto_ms      INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id             TEXT PRIMARY KEY,
    run_id              TEXT NOT NULL,
    barrier_id          TEXT NOT NULL,
    domain              TEXT NOT NULL,
    priority            INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'pending',
    attempts            INTEGER NOT NULL DEFAULT 0,
    max_attempts        INTEGER NOT NULL DEFAULT 3,
    next_eligible_at_ms INTEGER NOT NULL DEFAULT 0,
    receipt_hash        TEXT,
    last_fault          TEXT,
    last_error          TEXT,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS human_gates (
    gate_id         TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL,
    task_id         TEXT NOT NULL,
    action_name     TEXT NOT NULL,
    action_hash     TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    expires_at_ms   INTEGER NOT NULL,
    decided_by      TEXT,
    decided_at_ms   INTEGER
);

CREATE TABLE IF NOT EXISTS run_fsm (
    run_id            TEXT PRIMARY KEY,
    intent            TEXT NOT NULL,
    state             TEXT NOT NULL DEFAULT 'idle',
    current_wave      INTEGER NOT NULL DEFAULT 0,
    total_waves       INTEGER NOT NULL DEFAULT 0,
    current_round     INTEGER NOT NULL DEFAULT 1,
    contract_path     TEXT,
    active_barrier_id TEXT,
    pending_gate_id   TEXT,
    last_error        TEXT,
    updated_at_ms     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS slot_leases (
    slot_id             TEXT PRIMARY KEY,
    run_id              TEXT NOT NULL,
    wave_index          INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'active',
    created_at_ms       INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL,
    reclaimed_at_ms     INTEGER
);

CREATE TABLE IF NOT EXISTS delivery_sagas (
    saga_id         TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    branch_name     TEXT NOT NULL,
    base_branch     TEXT NOT NULL,
    target_remote   TEXT NOT NULL,
    commit_sha      TEXT,
    pr_url          TEXT,
    pr_number       INTEGER,
    state           TEXT NOT NULL DEFAULT 'pending',
    action_hash     TEXT NOT NULL,
    human_gate_id   TEXT,
    updated_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS goal_runs (
    goal_id                 TEXT PRIMARY KEY,
    title                   TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'active',
    current_milestone_index INTEGER NOT NULL DEFAULT 0,
    total_milestones        INTEGER NOT NULL,
    started_at_ms           INTEGER NOT NULL,
    elapsed_tokens          INTEGER NOT NULL DEFAULT 0,
    pause_reason            TEXT,
    pause_detail            TEXT,
    last_good_commit_sha    TEXT,
    updated_at_ms           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS goal_milestones (
    goal_id                 TEXT NOT NULL,
    milestone_index         INTEGER NOT NULL,
    milestone_id            TEXT NOT NULL,
    run_id                  TEXT NOT NULL,
    base_branch             TEXT NOT NULL,
    branch_name             TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'pending',
    rounds_completed        INTEGER NOT NULL DEFAULT 0,
    stagnant_rounds         INTEGER NOT NULL DEFAULT 0,
    last_p0                 INTEGER,
    last_p1                 INTEGER,
    last_failed_oracles     INTEGER,
    seen_hashes_json        TEXT NOT NULL DEFAULT '[]',
    convergence_trace_json  TEXT NOT NULL DEFAULT '[]',
    completed_commit_sha    TEXT,
    updated_at_ms           INTEGER NOT NULL,
    PRIMARY KEY(goal_id, milestone_index)
);

CREATE TABLE IF NOT EXISTS external_dispatches (
    dispatch_key      TEXT PRIMARY KEY,
    run_id            TEXT NOT NULL REFERENCES runs(run_id),
    stage_id          TEXT NOT NULL,
    attempt           INTEGER NOT NULL,
    runtime_kind      TEXT NOT NULL,
    external_run_id   TEXT,
    external_task_id  TEXT,
    external_dispatch TEXT,
    bot_item_number   INTEGER,
    owner_bot_role    TEXT NOT NULL,
    worktree_path     TEXT NOT NULL,
    base_sha          TEXT NOT NULL,
    status            TEXT NOT NULL,
    created_at_ms     INTEGER NOT NULL,
    updated_at_ms     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_ready ON tasks(status, domain, priority DESC, next_eligible_at_ms ASC);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_barriers_run ON barriers(run_id, wave_index);
CREATE INDEX IF NOT EXISTS idx_slot_leases_status ON slot_leases(status, lease_expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_delivery_sagas_run ON delivery_sagas(run_id);
CREATE INDEX IF NOT EXISTS idx_goal_milestones_goal ON goal_milestones(goal_id, milestone_index);
CREATE INDEX IF NOT EXISTS idx_external_dispatches_run ON external_dispatches(run_id, status);
"#;
