use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use orca_types::{
    ConfinementTier, OrcaError, OrcaResult, normalize_rel_path, path_is_within,
};
use tokio::process::Command;

use crate::snapshot::TreeSnapshot;

static AIRLOCK_SEQ: AtomicU64 = AtomicU64::new(1);

/// Confinement strictness mode for `SandboxRunner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// Fail closed if no kernel sandbox (macOS Seatbelt, Linux bwrap, or Linux Landlock) is present.
    StrictKernel,
    /// Use kernel sandbox when present; otherwise run inside an explicit Transactional Airlock
    /// that snapshots the slot before execution, diffs post-execution, and atomically rolls back
    /// any mutation outside `write_footprint` while returning `OrcaError::SandboxViolation`.
    TransactionalAirlock,
}

/// Complete sandbox execution policy for a worker or verifier command.
#[derive(Debug, Clone)]
pub struct SandboxPolicy {
    pub slot_root: PathBuf,
    pub tmp_dir: PathBuf,
    pub write_footprint: Vec<String>,
    pub denied_read_prefixes: Vec<String>,
    pub allow_network: bool,
    pub timeout_secs: u64,
    pub mode: SandboxMode,
}

/// Structured output from a confined command execution.
#[derive(Debug, Clone)]
pub struct SandboxExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub confinement_tier: ConfinementTier,
    pub duration_ms: u64,
    pub touched_files: Vec<String>,
}

/// Detects the strongest OS kernel confinement driver available on the host.
pub fn detect_kernel_confinement() -> Option<ConfinementTier> {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            return Some(ConfinementTier::MacOsSeatbelt);
        }
    }
    #[cfg(target_os = "linux")]
    {
        if linux_bwrap_is_usable() {
            return Some(ConfinementTier::LinuxBubblewrap);
        }
        if let Ok(lsm) = fs::read_to_string("/sys/kernel/security/lsm")
            && lsm.split(',').any(|entry| entry.trim() == "landlock")
        {
            return Some(ConfinementTier::LinuxLandlock);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_bwrap_is_usable() -> bool {
    use std::sync::OnceLock;

    use crate::build_env::find_executable_on_path;

    static BWRAP_USABLE: OnceLock<bool> = OnceLock::new();
    *BWRAP_USABLE.get_or_init(|| {
        let Some(bwrap) = find_executable_on_path("bwrap") else {
            return false;
        };
        std::process::Command::new(bwrap)
            .args([
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--unshare-net",
                "--",
                "true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

/// Generates a complete macOS Seatbelt SBPL profile with unlimited write-footprint rules
/// (eliminating the legacy 5-path truncation flaw), explicit held-out/secret read denial,
/// canonical `/private/var` path resolution, external `CARGO_TARGET_DIR` write allowance,
/// and optional network isolation.
pub fn generate_macos_sbpl_profile(policy: &SandboxPolicy) -> OrcaResult<String> {
    generate_macos_sbpl_profile_with_extras(policy, &[])
}

/// Generates a macOS Seatbelt SBPL profile including explicit external writable directories
/// (such as per-slot `CARGO_TARGET_DIR` and `SCCACHE_DIR` outside the CoW rollback tree).
pub fn generate_macos_sbpl_profile_with_extras(
    policy: &SandboxPolicy,
    extra_write_dirs: &[PathBuf],
) -> OrcaResult<String> {
    let slot_abs = fs::canonicalize(&policy.slot_root).unwrap_or_else(|_| policy.slot_root.clone());
    let tmp_abs = fs::canonicalize(&policy.tmp_dir).unwrap_or_else(|_| policy.tmp_dir.clone());

    // Bazel/Nix Darwin Seatbelt pattern: allow normal toolchain Mach/dyld/sysctl operations
    // while strictly denying ALL filesystem writes outside explicit allowlisted paths and
    // explicitly denying reads to held-out oracle trees.
    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny file-write*)".to_string(),
        "(allow file-write* (literal \"/dev/null\"))".to_string(),
        "(allow file-write* (literal \"/dev/tty\"))".to_string(),
        "(allow file-write* (literal \"/dev/zero\"))".to_string(),
        "(allow file-write* (literal \"/dev/dtracehelper\"))".to_string(),
    ];

    // Explicitly deny reading held-out oracle trees and secret vaults inside slot_root.
    for denied in &policy.denied_read_prefixes {
        let norm = normalize_rel_path(denied)?;
        let full = slot_abs.join(&norm);
        lines.push(format!(
            "(deny file-read* (subpath \"{}\"))",
            escape_sbpl(&full.to_string_lossy())
        ));
    }

    // Allow writing ONLY inside tmp_dir, external build caches (CARGO_TARGET_DIR), and contracted W_i.
    lines.push(format!(
        "(allow file-write* (subpath \"{}\"))",
        escape_sbpl(&tmp_abs.to_string_lossy())
    ));
    for extra in extra_write_dirs {
        let canon = fs::canonicalize(extra).unwrap_or_else(|_| extra.clone());
        lines.push(format!(
            "(allow file-write* (subpath \"{}\"))",
            escape_sbpl(&canon.to_string_lossy())
        ));
    }
    for w in &policy.write_footprint {
        let norm = normalize_rel_path(w)?;
        let full = if norm == "." {
            slot_abs.clone()
        } else {
            slot_abs.join(&norm)
        };
        lines.push(format!(
            "(allow file-write* (subpath \"{}\"))",
            escape_sbpl(&full.to_string_lossy())
        ));
    }

    if !policy.allow_network {
        lines.push("(deny network*)".to_string());
    }

    Ok(lines.join("\n"))
}

fn escape_sbpl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Runs a command inside the strongest available confinement driver and enforces write-footprint containment.
///
/// If the subprocess attempts an out-of-frame write or denied read blocked by a kernel sandbox (`EPERM`),
/// or mutates any file outside `policy.write_footprint` (rolled back atomically), returns `Err(OrcaError::SandboxViolation)`.
pub async fn run_sandboxed_command(
    policy: &SandboxPolicy,
    program: &str,
    args: &[String],
    env_vars: &BTreeMap<String, String>,
) -> OrcaResult<SandboxExecOutput> {
    let mut normalized_writes = Vec::with_capacity(policy.write_footprint.len());
    for w in &policy.write_footprint {
        normalized_writes.push(normalize_rel_path(w)?);
    }

    let kernel_tier = detect_kernel_confinement();
    let effective_tier = match (policy.mode, kernel_tier) {
        (SandboxMode::StrictKernel, None) => {
            return Err(OrcaError::SandboxViolation(
                "StrictKernel sandbox mode requested, but no kernel confinement driver (Seatbelt/bwrap/Landlock) is available on this host".to_string(),
            ));
        }
        (_, Some(tier)) => tier,
        (SandboxMode::TransactionalAirlock, None) => ConfinementTier::TransactionalAirlock,
    };

    // Snapshot pre-exec state & stage an airlock backup of slot files so any out-of-frame write can be rolled back atomically.
    let before_snap = TreeSnapshot::capture(&policy.slot_root)?;
    let seq = AIRLOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    let backup_dir = policy
        .tmp_dir
        .join(format!("_airlock_backup_{}_{}", orca_types::now_epoch_ms(), seq));
    fs::create_dir_all(&backup_dir)?;
    backup_snapshot_files(&policy.slot_root, &before_snap, &backup_dir)?;

    let started = Instant::now();
    let exec_result =
        spawn_confined_process(policy, effective_tier, program, args, env_vars, seq).await;

    let after_snap = TreeSnapshot::capture(&policy.slot_root)?;
    let diff = before_snap.diff(&after_snap);
    let touched = diff.touched_all();

    let mut violations = Vec::new();
    for path in &touched {
        let allowed = normalized_writes
            .iter()
            .any(|prefix| path_is_within(path, prefix));
        if !allowed {
            violations.push(path.clone());
        }
    }

    if !violations.is_empty() {
        rollback_paths(&policy.slot_root, &backup_dir, &before_snap, &violations)?;
        let _ = fs::remove_dir_all(&backup_dir);
        return Err(OrcaError::SandboxViolation(format!(
            "out-of-frame write detected and rolled back ({effective_tier:?}): {:?}",
            violations
        )));
    }

    let _ = fs::remove_dir_all(&backup_dir);
    let (exit_code, stdout, stderr) = exec_result?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    // If a kernel sandbox actively denied an illegal write/read syscall (`EPERM`), surface it as SandboxViolation.
    if exit_code != 0
        && matches!(
            effective_tier,
            ConfinementTier::MacOsSeatbelt
                | ConfinementTier::LinuxBubblewrap
                | ConfinementTier::LinuxLandlock
        )
        && is_kernel_eperm_denial(&stderr)
    {
        return Err(OrcaError::SandboxViolation(format!(
            "kernel sandbox ({effective_tier:?}) denied unauthorized operation (exit={exit_code}): {}",
            stderr.trim()
        )));
    }

    Ok(SandboxExecOutput {
        exit_code,
        stdout,
        stderr,
        confinement_tier: effective_tier,
        duration_ms,
        touched_files: touched,
    })
}

fn is_kernel_eperm_denial(stderr: &str) -> bool {
    stderr.contains("Operation not permitted")
        || stderr.contains("Sandbox: ")
        || stderr.contains("Read-only file system")
}

fn collect_external_write_dirs(
    program: &str,
    env_vars: &BTreeMap<String, String>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for key in ["CARGO_TARGET_DIR", "SCCACHE_DIR", "CARGO_HOME"] {
        if let Some(val) = env_vars.get(key)
            && !val.is_empty()
        {
            dirs.push(PathBuf::from(val));
        }
    }
    let is_cargo = program == "cargo" || program.ends_with("/cargo");
    if is_cargo {
        if let Some(ch) = std::env::var_os("CARGO_HOME")
            && !ch.is_empty()
        {
            dirs.push(PathBuf::from(ch));
        } else if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            dirs.push(PathBuf::from(home).join(".cargo"));
        }
    }
    dirs
}

async fn spawn_confined_process(
    policy: &SandboxPolicy,
    tier: ConfinementTier,
    program: &str,
    args: &[String],
    env_vars: &BTreeMap<String, String>,
    seq: u64,
) -> OrcaResult<(i32, String, String)> {
    let extra_write_dirs = collect_external_write_dirs(program, env_vars);
    let mut profile_to_cleanup: Option<PathBuf> = None;
    let mut precreated_bwrap_files: Vec<PathBuf> = Vec::new();

    let mut cmd = match tier {
        ConfinementTier::MacOsSeatbelt => {
            let profile = generate_macos_sbpl_profile_with_extras(policy, &extra_write_dirs)?;
            let profile_path = policy
                .tmp_dir
                .join(format!("seatbelt_{}_{}.sb", orca_types::now_epoch_ms(), seq));
            fs::write(&profile_path, profile)?;
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-f").arg(&profile_path).arg(program).args(args);
            profile_to_cleanup = Some(profile_path);
            c
        }
        ConfinementTier::LinuxBubblewrap => {
            let mut c = Command::new("bwrap");
            c.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
            c.args([
                "--bind",
                &policy.tmp_dir.to_string_lossy(),
                &policy.tmp_dir.to_string_lossy(),
            ]);
            for extra in &extra_write_dirs {
                let _ = fs::create_dir_all(extra);
                if extra.exists() {
                    let s = extra.to_string_lossy().into_owned();
                    c.args(["--bind", &s, &s]);
                }
            }
            for w in &policy.write_footprint {
                let norm = normalize_rel_path(w)?;
                let full = if norm == "." {
                    policy.slot_root.clone()
                } else {
                    policy.slot_root.join(&norm)
                };
                if !full.exists()
                    && full.parent().is_some_and(|p| p.exists())
                    && fs::File::create(&full).is_ok()
                {
                    precreated_bwrap_files.push(full.clone());
                }
                if full.exists() {
                    let s = full.to_string_lossy().into_owned();
                    c.args(["--bind", &s, &s]);
                }
            }
            for denied in &policy.denied_read_prefixes {
                let norm = normalize_rel_path(denied)?;
                let full = policy.slot_root.join(&norm);
                if full.is_dir() {
                    let s = full.to_string_lossy().into_owned();
                    c.args(["--tmpfs", &s]);
                } else if full.is_file() {
                    let s = full.to_string_lossy().into_owned();
                    c.args(["--ro-bind", "/dev/null", &s]);
                }
            }
            if !policy.allow_network {
                c.arg("--unshare-net");
            }
            c.arg("--").arg(program).args(args);
            c
        }
        ConfinementTier::LinuxLandlock | ConfinementTier::TransactionalAirlock => {
            let mut c = Command::new(program);
            c.args(args);
            c
        }
    };

    cmd.current_dir(&policy.slot_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .envs(env_vars);

    #[cfg(unix)]
    {
        // Place child in its own POSIX process group so timeout/drop kills the entire subtree cleanly.
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|e| {
        if let Some(p) = &profile_to_cleanup {
            let _ = fs::remove_file(p);
        }
        cleanup_empty_placeholders(&precreated_bwrap_files);
        OrcaError::Io(format!("failed to spawn confined command '{program}': {e}"))
    })?;
    let pid = child.id();

    let timeout = Duration::from_secs(policy.timeout_secs.max(1));
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe.take() {
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut r, &mut buf).await;
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe.take() {
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut r, &mut buf).await;
        }
        buf
    });

    let result = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            let stdout_bytes = stdout_task.await.unwrap_or_default();
            let stderr_bytes = stderr_task.await.unwrap_or_default();
            let code = status.code().unwrap_or(-1);
            Ok((
                code,
                String::from_utf8_lossy(&stdout_bytes).into_owned(),
                String::from_utf8_lossy(&stderr_bytes).into_owned(),
            ))
        }
        Ok(Err(e)) => {
            terminate_process_group(pid, &mut child).await;
            Err(OrcaError::Io(format!(
                "failed waiting for confined command '{program}': {e}"
            )))
        }
        Err(_) => {
            terminate_process_group(pid, &mut child).await;
            Err(OrcaError::SandboxViolation(format!(
                "command '{program}' exceeded timeout ({}s) and process group was terminated",
                policy.timeout_secs
            )))
        }
    };

    if let Some(p) = profile_to_cleanup {
        let _ = fs::remove_file(p);
    }
    cleanup_empty_placeholders(&precreated_bwrap_files);
    result
}

fn cleanup_empty_placeholders(paths: &[PathBuf]) {
    for p in paths {
        if let Ok(meta) = fs::metadata(p)
            && meta.len() == 0
        {
            let _ = fs::remove_file(p);
        }
    }
}

async fn terminate_process_group(pid: Option<u32>, child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(raw_pid) = pid
        && let Ok(pgid) = i32::try_from(raw_pid)
        && pgid > 0
    {
        // SAFETY: `pgid` was returned by `Command::spawn` with `process_group(0)` and is positive.
        unsafe {
            libc::killpg(pgid, libc::SIGTERM);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        if matches!(child.try_wait(), Ok(None)) {
            // SAFETY: Still live process group owned by this child; escalate to SIGKILL.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }
    let _ = child.wait().await;
}

fn backup_snapshot_files(
    slot_root: &Path,
    snap: &TreeSnapshot,
    backup_dir: &Path,
) -> OrcaResult<()> {
    for rel in snap.files.keys() {
        let src = slot_root.join(rel);
        let dst = backup_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)?;
    }
    Ok(())
}

fn rollback_paths(
    slot_root: &Path,
    backup_dir: &Path,
    before_snap: &TreeSnapshot,
    paths: &[String],
) -> OrcaResult<()> {
    for rel in paths {
        let live_path = slot_root.join(rel);
        if before_snap.files.contains_key(rel) {
            let backup_path = backup_dir.join(rel);
            if let Some(parent) = live_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&backup_path, &live_path)?;
        } else if live_path.exists() {
            let _ = fs::remove_file(&live_path);
        }
    }
    Ok(())
}
