use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use orca_types::{
    DEFAULT_FACTS_DB_PATH, DEFAULT_LEDGER_PATH, DEFAULT_STAGE_LEASE_KEY_PATH,
    DEFAULT_STAGE_LEASE_PATH, OrcaError, OrcaResult, RoleKind, StageLease, ToolName,
    UnsignedStageLease, WorkspacePolicy, hex_encode, now_epoch_ms, sha256_parts,
};

/// Default TTL for a signed Ephemeral Worker stage lease (2 hours).
pub const DEFAULT_STAGE_LEASE_TTL_SECS: u64 = 7200;

/// Request parameters for [`bind_stage_lease`].
#[derive(Debug, Clone)]
pub struct BindStageLeaseRequest {
    pub repo_root: PathBuf,
    pub worktree_root: PathBuf,
    pub run_id: String,
    pub stage_id: String,
    pub pack_id: String,
    pub base_sha: String,
    pub write_footprint: Vec<String>,
    pub ttl_secs: u64,
    pub ledger_path: Option<PathBuf>,
    pub facts_db_path: Option<PathBuf>,
    pub explicit_policy: Option<PathBuf>,
}

/// Loads the existing per-repo HMAC secret key at `<repo_root>/.orca/state/lease.key`
/// or initializes a fresh 256-bit key (mode `0600` on Unix).
pub fn load_or_create_lease_key(repo_root: &Path) -> OrcaResult<Vec<u8>> {
    let key_path = repo_root.join(DEFAULT_STAGE_LEASE_KEY_PATH);
    if key_path.is_file() {
        return load_lease_key(repo_root);
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let key_hex = generate_secret_key_hex()?;
    let tmp_path = key_path.with_extension(format!("key.{}.tmp", std::process::id()));
    fs::write(&tmp_path, key_hex.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp_path, &key_path)?;
    Ok(key_hex.into_bytes())
}

/// Strictly read-only loader for `<repo_root>/.orca/state/lease.key` used during fail-closed verification.
pub fn load_lease_key(repo_root: &Path) -> OrcaResult<Vec<u8>> {
    let key_path = repo_root.join(DEFAULT_STAGE_LEASE_KEY_PATH);
    if !key_path.is_file() {
        return Err(OrcaError::CapabilityViolation(format!(
            "missing stage lease verification key at {}",
            key_path.display()
        )));
    }
    let raw = fs::read(&key_path)?;
    let trimmed: Vec<u8> = raw
        .into_iter()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .collect();
    if trimmed.len() < 32 {
        return Err(OrcaError::CapabilityViolation(format!(
            "stage lease verification key at {} is shorter than 32 bytes",
            key_path.display()
        )));
    }
    Ok(trimmed)
}

fn generate_secret_key_hex() -> OrcaResult<String> {
    let mut buf = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom")
        && f.read_exact(&mut buf).is_ok()
    {
        return Ok(hex_encode(&buf));
    }
    // Cross-platform fallback when `/dev/urandom` is unavailable.
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let ptr_addr = (&buf as *const [u8; 32]) as usize;
    Ok(sha256_parts(&[
        b"orca-kernel-stage-lease-key-v1",
        &now_nanos.to_le_bytes(),
        &pid.to_le_bytes(),
        &ptr_addr.to_le_bytes(),
    ]))
}

/// Signs and atomically writes `<worktree>/.orca/stage-lease.json` for an Ephemeral Worker.
pub fn bind_stage_lease(req: &BindStageLeaseRequest) -> OrcaResult<(PathBuf, StageLease)> {
    if !req.repo_root.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "main repository directory does not exist: {}",
            req.repo_root.display()
        )));
    }
    if !req.worktree_root.is_dir() {
        return Err(OrcaError::NotFound(format!(
            "worktree directory does not exist: {}",
            req.worktree_root.display()
        )));
    }
    if req.ttl_secs == 0 {
        return Err(OrcaError::Validation(
            "stage lease --ttl-secs must be >= 1".to_string(),
        ));
    }

    let repo_canon = fs::canonicalize(&req.repo_root)?;
    let wt_canon = fs::canonicalize(&req.worktree_root)?;
    let (policy, _) = WorkspacePolicy::load_for_repo(&repo_canon, req.explicit_policy.as_deref())?;

    let pack_norm = req.pack_id.trim().to_ascii_lowercase();
    let (role, allowed_tools, write_footprint, denied_read_prefixes) = match pack_norm.as_str() {
        "core" | "backend" | "frontend" => {
            if req.write_footprint.is_empty() {
                return Err(OrcaError::Validation(format!(
                    "mutating pack '{pack_norm}' requires at least one --write-footprint prefix"
                )));
            }
            (
                RoleKind::Worker,
                ToolName::default_tools_for_role(RoleKind::Worker),
                req.write_footprint.clone(),
                policy.topology.held_out_prefixes.clone(),
            )
        }
        "audit" => {
            if !req.write_footprint.is_empty() {
                return Err(OrcaError::CapabilityViolation(
                    "read-only pack 'audit' MUST NOT be bound with non-empty --write-footprint"
                        .to_string(),
                ));
            }
            (
                RoleKind::Auditor,
                ToolName::default_tools_for_role(RoleKind::Auditor),
                Vec::new(),
                Vec::new(),
            )
        }
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported ephemeral worker pack '{other}': expected one of [core, backend, frontend, audit]"
            )));
        }
    };

    let ledger_path = req
        .ledger_path
        .clone()
        .unwrap_or_else(|| repo_canon.join(DEFAULT_LEDGER_PATH));
    let facts_db_path = match &req.facts_db_path {
        Some(p) => Some(p.display().to_string()),
        None => {
            let candidate = repo_canon.join(DEFAULT_FACTS_DB_PATH);
            candidate.is_file().then(|| candidate.display().to_string())
        }
    };

    let now_ms = now_epoch_ms();
    let ttl_ms = i64::try_from(req.ttl_secs)
        .unwrap_or(i64::MAX / 1000)
        .saturating_mul(1000);
    let expires_at_ms = now_ms.saturating_add(ttl_ms);
    let lease_id = format!("lease-{}-{}-{now_ms}", pack_norm, req.stage_id);

    let key = load_or_create_lease_key(&repo_canon)?;
    let lease = StageLease::sign(
        UnsignedStageLease {
            lease_id,
            run_id: req.run_id.clone(),
            stage_id: req.stage_id.clone(),
            role,
            pack_id: pack_norm,
            repo_root: repo_canon.display().to_string(),
            worktree_root: wt_canon.display().to_string(),
            base_sha: req.base_sha.clone(),
            ledger_path: ledger_path.display().to_string(),
            facts_db_path,
            write_footprint,
            denied_read_prefixes,
            allowed_tools,
            issued_at_ms: now_ms,
            expires_at_ms,
        },
        &key,
    )?;

    let lease_path = wt_canon.join(DEFAULT_STAGE_LEASE_PATH);
    if let Some(parent) = lease_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = lease_path.with_extension(format!("json.{}.tmp", std::process::id()));
    fs::write(&tmp_path, serde_json::to_vec_pretty(&lease)?)?;
    fs::rename(&tmp_path, &lease_path)?;
    Ok((lease_path, lease))
}

/// Removes `<worktree_root>/.orca/stage-lease.json` if present (idempotent).
pub fn unbind_stage_lease(worktree_root: &Path) -> OrcaResult<bool> {
    let lease_path = worktree_root.join(DEFAULT_STAGE_LEASE_PATH);
    if lease_path.is_file() {
        fs::remove_file(&lease_path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Walks upward from `start_dir` to locate `<worktree>/.orca/stage-lease.json`.
///
/// Returns `Some((worktree_root, lease_file_path))` for the nearest enclosing worktree.
pub fn find_stage_lease_upward(start_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut current = fs::canonicalize(start_dir).unwrap_or_else(|_| start_dir.to_path_buf());
    loop {
        let candidate = current.join(DEFAULT_STAGE_LEASE_PATH);
        if candidate.is_file() {
            return Some((current, candidate));
        }
        if !current.pop() {
            return None;
        }
    }
}

/// Reads and performs fail-closed HMAC + expiry + worktree verification on a discovered lease file.
pub fn load_and_verify_stage_lease(
    worktree_root: &Path,
    lease_path: &Path,
) -> OrcaResult<StageLease> {
    let raw = fs::read_to_string(lease_path).map_err(|e| {
        OrcaError::CapabilityViolation(format!(
            "failed to read stage lease {}: {e}",
            lease_path.display()
        ))
    })?;
    let lease: StageLease = serde_json::from_str(&raw).map_err(|e| {
        OrcaError::CapabilityViolation(format!(
            "malformed stage lease JSON at {}: {e}",
            lease_path.display()
        ))
    })?;
    let repo_root = PathBuf::from(&lease.repo_root);
    let key = load_lease_key(&repo_root)?;
    lease.verify(&key, now_epoch_ms(), worktree_root)?;
    Ok(lease)
}
