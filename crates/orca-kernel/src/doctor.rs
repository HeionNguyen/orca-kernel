use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_intel::WorkspaceDag;
use orca_types::{
    DEFAULT_REPO_POLICY_LOCK, DEFAULT_REPO_POLICY_TOML, OrcaResult, WorkspacePolicy,
    resolve_git_common_dir, resolve_main_repo_root,
};
use orca_verify::check_policy_drift;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::adapter::{ExecutionRuntimeAdapter, OrcaCliAdapter};
use crate::botpacks::{parse_role_marker_from_soul, validate_bot_packs};
use crate::skills::{WORKER_UNIVERSAL_STUB_MD, default_worker_skill_dir};
use crate::sync_bots::{
    KERNEL_BOT_SKILL_DIR_PREFIX, default_kernel_packs_dir, default_orca_bots_dir,
    discover_orca_bot_homes,
};

/// Severity status of a single `orca-kernel doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

/// Result of one diagnostic check executed by `orca-kernel doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorCheckResult {
    pub id: String,
    pub title: String,
    pub status: DoctorCheckStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

/// Complete diagnostic report emitted by `orca-kernel doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorReport {
    pub kernel_version: String,
    pub overall_ok: bool,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub skip_count: usize,
    pub checks: Vec<DoctorCheckResult>,
}

/// Configuration inputs for running `run_doctor`.
#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub kernel_home: PathBuf,
    pub orca_bots_dir: PathBuf,
    pub worker_skill_dir: PathBuf,
    pub repo_root: Option<PathBuf>,
    pub orca_bin: Option<PathBuf>,
    pub orca_user_data_dir: Option<PathBuf>,
    pub orca_timeout_secs: u64,
    pub live_cli_subcommands: BTreeSet<String>,
}

impl DoctorOptions {
    pub fn from_defaults(
        repo_root: Option<PathBuf>,
        orca_bin: Option<PathBuf>,
        orca_timeout_secs: u64,
        live_cli_subcommands: BTreeSet<String>,
    ) -> OrcaResult<Self> {
        let packs_dir = default_kernel_packs_dir()?;
        let kernel_home = packs_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".orca/kernel"));
        Ok(Self {
            kernel_home,
            orca_bots_dir: default_orca_bots_dir()?,
            worker_skill_dir: default_worker_skill_dir()?,
            repo_root,
            orca_bin,
            orca_user_data_dir: None,
            orca_timeout_secs,
            live_cli_subcommands,
        })
    }
}

/// Executes all 6 runtime integration diagnostics for `orca-kernel` + StablyAI Orca.
pub fn run_doctor(opts: &DoctorOptions) -> OrcaResult<DoctorReport> {
    let adapter = OrcaCliAdapter::new(opts.orca_bin.clone(), opts.orca_timeout_secs)
        .with_user_data_path(opts.orca_user_data_dir.clone());
    run_doctor_with_adapter(opts, &adapter)
}

/// Executes all 6 runtime integration diagnostics using an injected `ExecutionRuntimeAdapter`.
pub fn run_doctor_with_adapter(
    opts: &DoctorOptions,
    adapter: &dyn ExecutionRuntimeAdapter,
) -> OrcaResult<DoctorReport> {
    let mut checks = Vec::with_capacity(6);

    // Check 1: ~/.orca/kernel/bin/orca-kernel & ~/.orca/kernel/packs/ (5 formal axioms + markers)
    checks.push(check_kernel_home(&opts.kernel_home, &opts.live_cli_subcommands));

    // Check 2: ~/.agents/skills/orca-kernel-worker/SKILL.md stub present & matches binary
    checks.push(check_worker_skill_stub(&opts.worker_skill_dir));

    // Check 3: StablyAI Orca CLI availability (`orca status --json`)
    let health = adapter.probe_health();
    let orca_available = match &health {
        Ok(h) if h.available => {
            checks.push(DoctorCheckResult {
                id: "orca_cli".to_string(),
                title: "StablyAI Orca CLI health".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: format!(
                    "available at {} (version={}, {})",
                    h.binary_path.as_deref().unwrap_or("orca"),
                    h.version.as_deref().unwrap_or("unknown"),
                    h.detail
                ),
                remediation: None,
            });
            true
        }
        Ok(h) => {
            checks.push(DoctorCheckResult {
                id: "orca_cli".to_string(),
                title: "StablyAI Orca CLI health".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: h.detail.clone(),
                remediation: Some(
                    "Launch StablyAI Orca desktop app and ensure `orca` is in PATH or ~/.orca/cli/bin/orca"
                        .to_string(),
                ),
            });
            false
        }
        Err(e) => {
            checks.push(DoctorCheckResult {
                id: "orca_cli".to_string(),
                title: "StablyAI Orca CLI health".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: e.to_string(),
                remediation: Some("Verify `orca status --json` succeeds in your shell".to_string()),
            });
            false
        }
    };

    // Check 4: Single Host MCP Server `orca-kernel` (`stdio`, non-shared, `--auto-discover`)
    if orca_available {
        checks.push(check_host_mcp_server(adapter));
    } else {
        checks.push(DoctorCheckResult {
            id: "host_mcp".to_string(),
            title: "Host MCP server (orca-kernel)".to_string(),
            status: DoctorCheckStatus::Skip,
            detail: "skipped because StablyAI Orca CLI is unavailable".to_string(),
            remediation: Some("Fix `orca_cli` first, then re-run `orca-kernel doctor`".to_string()),
        });
    }

    // Check 5: 6 Control Bots in ~/.orca/bots/*/bot.json synced with SOUL.md marker & skills/orca-kernel-<role>/
    checks.push(check_control_bots_sync(
        &opts.kernel_home.join("packs"),
        &opts.orca_bots_dir,
    ));

    // Check 6: Repo `.orca/policy.toml`, `.orca/policy.lock` drift, and `.gitignore` hygiene
    checks.push(check_repo_hygiene(opts.repo_root.as_deref()));

    let pass_count = checks
        .iter()
        .filter(|c| c.status == DoctorCheckStatus::Pass)
        .count();
    let warn_count = checks
        .iter()
        .filter(|c| c.status == DoctorCheckStatus::Warn)
        .count();
    let fail_count = checks
        .iter()
        .filter(|c| c.status == DoctorCheckStatus::Fail)
        .count();
    let skip_count = checks
        .iter()
        .filter(|c| c.status == DoctorCheckStatus::Skip)
        .count();

    Ok(DoctorReport {
        kernel_version: env!("CARGO_PKG_VERSION").to_string(),
        overall_ok: fail_count == 0,
        pass_count,
        warn_count,
        fail_count,
        skip_count,
        checks,
    })
}

/// Renders a concise human-readable diagnostic table for `--format text`.
pub fn render_doctor_text(report: &DoctorReport) -> String {
    let mut out = format!(
        "orca-kernel doctor (v{}): {} pass, {} warn, {} fail, {} skip\n",
        report.kernel_version,
        report.pass_count,
        report.warn_count,
        report.fail_count,
        report.skip_count
    );
    for c in &report.checks {
        let badge = match c.status {
            DoctorCheckStatus::Pass => "PASS",
            DoctorCheckStatus::Warn => "WARN",
            DoctorCheckStatus::Fail => "FAIL",
            DoctorCheckStatus::Skip => "SKIP",
        };
        out.push_str(&format!("[{badge}] {} ({}): {}\n", c.title, c.id, c.detail));
        if let Some(rem) = &c.remediation {
            out.push_str(&format!("       -> {rem}\n"));
        }
    }
    out
}

fn check_kernel_home(kernel_home: &Path, live_cmds: &BTreeSet<String>) -> DoctorCheckResult {
    let bin_path = kernel_home.join("bin/orca-kernel");
    let packs_dir = kernel_home.join("packs");

    let mut problems = Vec::new();
    if !bin_path.is_file() {
        problems.push(format!("missing binary {}", bin_path.display()));
    }
    if !packs_dir.is_dir() {
        problems.push(format!("missing packs directory {}", packs_dir.display()));
    } else {
        let policy = WorkspacePolicy::neutral_default();
        match validate_bot_packs(&packs_dir, live_cmds, &policy.pack_axioms) {
            Ok(rep) => {
                if rep.total_packs < 6 {
                    problems.push(format!(
                        "expected 6 control packs in {}, found {}",
                        packs_dir.display(),
                        rep.total_packs
                    ));
                }
            }
            Err(e) => problems.push(format!("pack axiom validation failed: {e}")),
        }
    }

    if !problems.is_empty() {
        return DoctorCheckResult {
            id: "kernel_home".to_string(),
            title: "Kernel namespace (~/.orca/kernel)".to_string(),
            status: DoctorCheckStatus::Fail,
            detail: problems.join("; "),
            remediation: Some("Run `./scripts/install-orca-kernel.sh`".to_string()),
        };
    }

    let on_path = orca_substrate::find_executable_on_path("orca-kernel");
    let is_default_home = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".orca").join("kernel"))
        .is_some_and(|def| def == kernel_home);

    match on_path {
        Some(resolved) => DoctorCheckResult {
            id: "kernel_home".to_string(),
            title: "Kernel namespace (~/.orca/kernel)".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!(
                "binary (on PATH at {}) and 6 axiom-verified packs installed at {}",
                resolved.display(),
                kernel_home.display()
            ),
            remediation: None,
        },
        None if is_default_home => DoctorCheckResult {
            id: "kernel_home".to_string(),
            title: "Kernel namespace (~/.orca/kernel)".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: format!(
                "binary and 6 axiom-verified packs installed at {}, but `orca-kernel` is not on PATH (non-interactive worker shells may hit exit 127)",
                kernel_home.display()
            ),
            remediation: Some(format!(
                "Run `./scripts/install-orca-kernel.sh` or symlink `ln -sf {} ~/.cargo/bin/orca-kernel`",
                bin_path.display()
            )),
        },
        None => DoctorCheckResult {
            id: "kernel_home".to_string(),
            title: "Kernel namespace (~/.orca/kernel)".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!(
                "binary and 6 axiom-verified packs installed at {}",
                kernel_home.display()
            ),
            remediation: None,
        },
    }
}

fn check_worker_skill_stub(worker_skill_dir: &Path) -> DoctorCheckResult {
    let skill_file = worker_skill_dir.join("SKILL.md");
    match fs::read_to_string(&skill_file) {
        Ok(content) if content == WORKER_UNIVERSAL_STUB_MD => DoctorCheckResult {
            id: "worker_skill".to_string(),
            title: "Universal worker skill stub".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!("exact hybrid stub installed at {}", skill_file.display()),
            remediation: None,
        },
        Ok(_) => DoctorCheckResult {
            id: "worker_skill".to_string(),
            title: "Universal worker skill stub".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: format!(
                "{} exists but differs from current binary stub",
                skill_file.display()
            ),
            remediation: Some(
                "Run `orca-kernel sync-bots` or `./scripts/install-orca-kernel.sh` to refresh"
                    .to_string(),
            ),
        },
        Err(_) => DoctorCheckResult {
            id: "worker_skill".to_string(),
            title: "Universal worker skill stub".to_string(),
            status: DoctorCheckStatus::Fail,
            detail: format!("missing {}", skill_file.display()),
            remediation: Some(
                "Run `orca-kernel sync-bots` or `./scripts/install-orca-kernel.sh`".to_string(),
            ),
        },
    }
}

fn check_host_mcp_server(adapter: &dyn ExecutionRuntimeAdapter) -> DoctorCheckResult {
    match adapter.list_host_mcp_servers() {
        Ok(servers) => {
            let matching = servers.iter().find(|s| {
                s.name.to_ascii_lowercase().contains("orca-kernel")
                    || s.command
                        .as_deref()
                        .is_some_and(|c| c.ends_with("orca-kernel"))
            });
            let Some(srv) = matching else {
                return DoctorCheckResult {
                    id: "host_mcp".to_string(),
                    title: "Host MCP server (orca-kernel)".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: "no `orca-kernel` Host MCP server registered in StablyAI Orca"
                        .to_string(),
                    remediation: Some(
                        "Add 1 Host MCP server in Orca UI: command=~/.orca/kernel/bin/orca-kernel args=[\"serve-mcp\",\"--auto-discover\"] (sharedProcess=false)"
                            .to_string(),
                    ),
                };
            };

            if let Some(transport) = srv.transport.as_deref()
                && !transport.eq_ignore_ascii_case("command")
                && !transport.eq_ignore_ascii_case("stdio")
            {
                return DoctorCheckResult {
                    id: "host_mcp".to_string(),
                    title: "Host MCP server (orca-kernel)".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: format!(
                        "server '{}' uses unsupported transport '{}' (must be `command`/stdio)",
                        srv.name, transport
                    ),
                    remediation: Some(
                        "Re-register `orca-kernel` as a local `command` MCP server in StablyAI Orca settings"
                            .to_string(),
                    ),
                };
            }

            let mut warnings = Vec::new();
            let deep_config_inspected = srv.command.is_some() || !srv.args.is_empty();
            if deep_config_inspected {
                let has_serve_mcp = srv.args.iter().any(|a| a == "serve-mcp");
                let has_auto_discover = srv.args.iter().any(|a| a == "--auto-discover");
                if !has_serve_mcp || !has_auto_discover {
                    return DoctorCheckResult {
                        id: "host_mcp".to_string(),
                        title: "Host MCP server (orca-kernel)".to_string(),
                        status: DoctorCheckStatus::Fail,
                        detail: format!(
                            "server '{}' args {:?} missing `serve-mcp --auto-discover`",
                            srv.name, srv.args
                        ),
                        remediation: Some(
                            "Configure args as `serve-mcp --auto-discover` in StablyAI Orca MCP settings"
                                .to_string(),
                        ),
                    };
                }
            }
            if srv.shared_process == Some(true) {
                warnings.push(
                    "sharedProcess=true breaks per-worktree cwd auto-discovery (must be false)"
                        .to_string(),
                );
            }
            if srv.enabled == Some(false) {
                warnings.push("MCP server is currently disabled".to_string());
            }
            if srv.enabled_for_new_workspaces == Some(false) {
                warnings.push(
                    "enabledForNewWorkspaces=false (new worktrees will not inherit orca-kernel MCP)"
                        .to_string(),
                );
            }
            if !srv.agents_off.is_empty() {
                warnings.push(format!(
                    "disabled for agent(s): {}",
                    srv.agents_off.join(", ")
                ));
            }

            if warnings.is_empty() {
                let detail = if deep_config_inspected {
                    format!(
                        "registered '{}' (transport={}, serve-mcp --auto-discover, sharedProcess=false)",
                        srv.name,
                        srv.transport.as_deref().unwrap_or("command")
                    )
                } else {
                    format!(
                        "registered '{}' (transport={}, enabledForNewWorkspaces={})",
                        srv.name,
                        srv.transport.as_deref().unwrap_or("command"),
                        srv.enabled_for_new_workspaces.unwrap_or(true)
                    )
                };
                DoctorCheckResult {
                    id: "host_mcp".to_string(),
                    title: "Host MCP server (orca-kernel)".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail,
                    remediation: None,
                }
            } else {
                DoctorCheckResult {
                    id: "host_mcp".to_string(),
                    title: "Host MCP server (orca-kernel)".to_string(),
                    status: DoctorCheckStatus::Warn,
                    detail: warnings.join("; "),
                    remediation: Some(
                        "Set sharedProcess=false, enable all required agents, and enable for new workspaces in StablyAI Orca MCP settings"
                            .to_string(),
                    ),
                }
            }
        }
        Err(e) => DoctorCheckResult {
            id: "host_mcp".to_string(),
            title: "Host MCP server (orca-kernel)".to_string(),
            status: DoctorCheckStatus::Fail,
            detail: e.to_string(),
            remediation: Some("Verify `orca mcp list --json` works".to_string()),
        },
    }
}

fn check_control_bots_sync(packs_dir: &Path, orca_bots_dir: &Path) -> DoctorCheckResult {
    let expected_roles = ["lead", "core", "backend", "frontend", "audit", "ops"];
    let discovered = match discover_orca_bot_homes(orca_bots_dir) {
        Ok(v) => v,
        Err(e) => {
            return DoctorCheckResult {
                id: "control_bots".to_string(),
                title: "6 Control Bots sync (~/.orca/bots)".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: format!("failed scanning {}: {e}", orca_bots_dir.display()),
                remediation: Some("Create 6 Control Bots in StablyAI Orca UI, then run `orca-kernel sync-bots`".to_string()),
            };
        }
    };

    let mut role_to_bot: BTreeMap<String, PathBuf> = BTreeMap::new();
    for bot in &discovered {
        let soul_path = bot.folder_path.join("SOUL.md");
        if let Ok(soul) = fs::read_to_string(&soul_path)
            && let Some(role) = parse_role_marker_from_soul(&soul)
        {
            role_to_bot.insert(role, bot.folder_path.clone());
        }
    }

    let mut missing_or_stale = Vec::new();
    for role in expected_roles {
        let Some(bot_dir) = role_to_bot.get(role) else {
            missing_or_stale.push(format!("missing synced bot for role '{role}'"));
            continue;
        };
        let skill_file = bot_dir
            .join("skills")
            .join(format!("{KERNEL_BOT_SKILL_DIR_PREFIX}{role}"))
            .join("SKILL.md");
        if !skill_file.is_file() {
            missing_or_stale.push(format!(
                "role '{role}' missing {}",
                skill_file.display()
            ));
        }
        let pack_soul = packs_dir.join(role).join("SOUL.md");
        if let (Ok(src), Ok(dst)) = (
            fs::read_to_string(&pack_soul),
            fs::read_to_string(bot_dir.join("SOUL.md")),
        ) && !dst.contains(src.trim())
        {
            missing_or_stale.push(format!(
                "role '{role}' SOUL.md is out of sync with {}",
                pack_soul.display()
            ));
        }
    }

    if missing_or_stale.is_empty() {
        DoctorCheckResult {
            id: "control_bots".to_string(),
            title: "6 Control Bots sync (~/.orca/bots)".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!(
                "all 6 Control Bots synced with role markers & kernel skills under {}",
                orca_bots_dir.display()
            ),
            remediation: None,
        }
    } else {
        DoctorCheckResult {
            id: "control_bots".to_string(),
            title: "6 Control Bots sync (~/.orca/bots)".to_string(),
            status: DoctorCheckStatus::Fail,
            detail: missing_or_stale.join("; "),
            remediation: Some(
                "Create all 6 Control Bots in StablyAI Orca UI, then run `orca-kernel sync-bots`"
                    .to_string(),
            ),
        }
    }
}

fn git_path_is_ignored(repo: &Path, rel_path: &str) -> Option<bool> {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["check-ignore", "-q", "--no-index", rel_path])
        .status()
        .ok()?;
    match status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

fn git_tracked_orca_files(repo: &Path) -> Option<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["ls-files", "--", ".orca"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let files = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    Some(files)
}

fn check_repo_hygiene(repo_opt: Option<&Path>) -> DoctorCheckResult {
    let title = "Repository policy & git exclusion hygiene".to_string();
    let Some(repo) = repo_opt else {
        return DoctorCheckResult {
            id: "repo_hygiene".to_string(),
            title,
            status: DoctorCheckStatus::Skip,
            detail: "no --repo specified".to_string(),
            remediation: None,
        };
    };

    let main_repo = resolve_main_repo_root(repo);
    let common_git_dir = resolve_git_common_dir(repo);
    let policy_path = main_repo.join(DEFAULT_REPO_POLICY_TOML);
    let lock_path = main_repo.join(DEFAULT_REPO_POLICY_LOCK);
    if common_git_dir.is_none() && !policy_path.is_file() {
        return DoctorCheckResult {
            id: "repo_hygiene".to_string(),
            title,
            status: DoctorCheckStatus::Skip,
            detail: format!("{} is not a git repo or policy workspace", repo.display()),
            remediation: None,
        };
    }

    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if !policy_path.is_file() {
        warnings.push(format!("missing {}", DEFAULT_REPO_POLICY_TOML));
    } else {
        match WorkspacePolicy::load_from_path(&policy_path) {
            Ok(policy) => {
                if policy.topology.rules.is_empty()
                    && let Ok(dag) = WorkspaceDag::load_from_cargo_metadata(&main_repo)
                    && dag.nodes.len() > 1
                {
                    warnings.push(format!(
                        "policy is an unconfigured neutral scaffold on a {}-crate workspace (topology.rules is empty)",
                        dag.nodes.len()
                    ));
                }
            }
            Err(e) => errors.push(format!("invalid {}: {e}", DEFAULT_REPO_POLICY_TOML)),
        }

        if !lock_path.is_file() {
            warnings.push(format!(
                "missing {} (policy drift lock not initialized)",
                DEFAULT_REPO_POLICY_LOCK
            ));
        } else {
            match check_policy_drift(&main_repo, &policy_path, &lock_path) {
                Ok(drift) if !drift.fresh => {
                    errors.push(format!(
                        "policy drift detected ({} finding(s)) against {}",
                        drift.findings.len(),
                        DEFAULT_REPO_POLICY_LOCK
                    ));
                }
                Ok(_) => {}
                Err(e) => errors.push(format!("policy drift check failed: {e}")),
            }
        }
    }

    if common_git_dir.is_some() {
        let policy_ignored = git_path_is_ignored(repo, DEFAULT_REPO_POLICY_TOML).unwrap_or(false);
        let state_ignored =
            git_path_is_ignored(repo, ".orca/state/kernel.sqlite").unwrap_or(false);
        if !policy_ignored || !state_ignored {
            warnings.push(
                "`.orca/` is not git-ignored (run `orca-kernel policy lock --repo .` to add `.orca/` to `.git/info/exclude`, or add `.orca/` to `.gitignore`)"
                    .to_string(),
            );
        }

        if let Some(tracked) = git_tracked_orca_files(repo)
            && !tracked.is_empty()
        {
            warnings.push(format!(
                "{} tracked file(s) found under `.orca/` (e.g. `{}`); run `git rm --cached -r .orca` to keep `.orca/` out-of-band",
                tracked.len(),
                tracked[0]
            ));
        }
    }

    if !errors.is_empty() {
        DoctorCheckResult {
            id: "repo_hygiene".to_string(),
            title,
            status: DoctorCheckStatus::Fail,
            detail: errors.join("; "),
            remediation: Some(
                "Run `orca-kernel policy lock --repo .` to reconcile, re-lock, and update `.git/info/exclude`"
                    .to_string(),
            ),
        }
    } else if !warnings.is_empty() {
        DoctorCheckResult {
            id: "repo_hygiene".to_string(),
            title,
            status: DoctorCheckStatus::Warn,
            detail: warnings.join("; "),
            remediation: Some(
                "Configure `.orca/policy.toml`, run `orca-kernel policy lock --repo .` (writes `.orca/` to `.git/info/exclude`), and keep `.orca/` untracked"
                    .to_string(),
            ),
        }
    } else {
        DoctorCheckResult {
            id: "repo_hygiene".to_string(),
            title,
            status: DoctorCheckStatus::Pass,
            detail: format!(
                "{} matches {} and out-of-band `.orca/` git exclusion verified",
                DEFAULT_REPO_POLICY_TOML, DEFAULT_REPO_POLICY_LOCK
            ),
            remediation: None,
        }
    }
}
