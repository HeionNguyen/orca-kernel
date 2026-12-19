use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{OrcaError, OrcaResult};
use crate::hash::{normalize_rel_path, path_is_within, sha256_parts};

/// Authoritative Studio / Kernel role attached to a capability token and Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoleKind {
    Coordinator,
    Planner,
    Worker,
    Verifier,
    Auditor,
}

/// The 5 mathematical Capability Archetypes (Mechanism) decoupled from arbitrary repo bot names (Policy).
///
/// Maps Team Topologies + CS Systems primitives onto structural capability boundaries:
/// - `Controller`: Declarative Reconciliation Loop (Control Plane, zero repo writes).
/// - `ContractSteward`: Interface Algebra & Reproducible Merge Queue (shared/glue/docs integration).
/// - `DomainExecutor`: Parameterized domain implementation & Erlang-style supervision over disjoint tiers.
/// - `AdversarialVerifier`: Independent verification & held-out oracle review (Clark-Wilson SoD, zero repo writes).
/// - `ReliabilitySteward`: Active SRE, ledger integrity, crash recovery & Human-Gated maintenance (zero repo writes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityArchetype {
    Controller,
    ContractSteward,
    DomainExecutor,
    AdversarialVerifier,
    ReliabilitySteward,
}

impl CapabilityArchetype {
    /// Returns `true` only for archetypes permitted to hold repository mutation (`EditInFrame`).
    pub const fn is_mutating(self) -> bool {
        matches!(self, Self::ContractSteward | Self::DomainExecutor)
    }

    /// Canonical kernel `RoleKind` corresponding to this capability archetype.
    pub const fn default_role_kind(self) -> RoleKind {
        match self {
            Self::Controller => RoleKind::Coordinator,
            Self::ContractSteward | Self::DomainExecutor => RoleKind::Worker,
            Self::AdversarialVerifier => RoleKind::Auditor,
            Self::ReliabilitySteward => RoleKind::Planner,
        }
    }
}

/// The 5 focused ACI tool primitives exposed over per-task OCap Unix Domain Sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolName {
    Lens,
    EditInFrame,
    Verify,
    Admit,
    Checkpoint,
}

impl ToolName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lens => "lens",
            Self::EditInFrame => "edit_in_frame",
            Self::Verify => "verify",
            Self::Admit => "admit",
            Self::Checkpoint => "checkpoint",
        }
    }

    /// Canonical default tool set for each role (least privilege).
    pub fn default_tools_for_role(role: RoleKind) -> BTreeSet<ToolName> {
        let mut set = BTreeSet::new();
        match role {
            RoleKind::Coordinator => {
                set.insert(ToolName::Lens);
                set.insert(ToolName::Verify);
                set.insert(ToolName::Admit);
                set.insert(ToolName::Checkpoint);
            }
            RoleKind::Planner => {
                set.insert(ToolName::Lens);
                set.insert(ToolName::Checkpoint);
            }
            RoleKind::Worker => {
                set.insert(ToolName::Lens);
                set.insert(ToolName::EditInFrame);
                set.insert(ToolName::Verify);
                set.insert(ToolName::Checkpoint);
            }
            RoleKind::Verifier => {
                set.insert(ToolName::Lens);
                set.insert(ToolName::Verify);
                set.insert(ToolName::Admit);
                set.insert(ToolName::Checkpoint);
            }
            RoleKind::Auditor => {
                set.insert(ToolName::Lens);
                set.insert(ToolName::Verify);
                set.insert(ToolName::Checkpoint);
            }
        }
        set
    }
}

/// Default read-denied prefixes (held-out verification oracles & secret vaults) that workers MUST NOT read.
pub const DEFAULT_HELD_OUT_PREFIX: &str = "held_out_tests";

/// Attenuation request passed to `CapToken::attenuate` to derive a strictly narrower child capability.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AttenuationRequest {
    pub child_token_id: String,
    pub child_task_id: String,
    pub child_role: RoleKind,
    pub allowed_tools: BTreeSet<ToolName>,
    pub read_roots: Vec<String>,
    pub write_roots: Vec<String>,
    pub extra_denied_read_prefixes: Vec<String>,
    pub max_tool_calls: u32,
    pub max_bytes_written: u64,
    pub max_duration_secs: u64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
struct RawCapToken {
    token_id: String,
    run_id: String,
    task_id: String,
    role: RoleKind,
    allowed_tools: BTreeSet<ToolName>,
    read_roots: Vec<String>,
    write_roots: Vec<String>,
    denied_read_prefixes: Vec<String>,
    max_tool_calls: u32,
    max_bytes_written: u64,
    max_duration_secs: u64,
    expires_at_ms: i64,
    parent_token_hash: Option<String>,
}

/// Unforgeable Object-Capability (`OCap`) token bound authoritatively to a task's Unix Domain Socket.
///
/// Invariants enforced on construction, deserialization (`try_from`), and `attenuate`:
/// - Non-empty `token_id`, `run_id`, `task_id`.
/// - All `read_roots`, `write_roots`, and `denied_read_prefixes` are normalized relative paths.
/// - `Auditor` / `Planner` roles cannot possess `ToolName::EditInFrame` or non-empty `write_roots`.
/// - Every `write_root` MUST NOT fall inside any `denied_read_prefixes`.
/// - `max_tool_calls > 0` and `max_duration_secs > 0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawCapToken")]
pub struct CapToken {
    pub token_id: String,
    pub run_id: String,
    pub task_id: String,
    pub role: RoleKind,
    pub allowed_tools: BTreeSet<ToolName>,
    pub read_roots: Vec<String>,
    pub write_roots: Vec<String>,
    pub denied_read_prefixes: Vec<String>,
    pub max_tool_calls: u32,
    pub max_bytes_written: u64,
    pub max_duration_secs: u64,
    pub expires_at_ms: i64,
    pub parent_token_hash: Option<String>,
}

impl TryFrom<RawCapToken> for CapToken {
    type Error = OrcaError;

    fn try_from(raw: RawCapToken) -> Result<Self, Self::Error> {
        CapToken::new(
            raw.token_id,
            raw.run_id,
            raw.task_id,
            raw.role,
            raw.allowed_tools,
            raw.read_roots,
            raw.write_roots,
            raw.denied_read_prefixes,
            raw.max_tool_calls,
            raw.max_bytes_written,
            raw.max_duration_secs,
            raw.expires_at_ms,
            raw.parent_token_hash,
        )
    }
}

impl CapToken {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        token_id: String,
        run_id: String,
        task_id: String,
        role: RoleKind,
        allowed_tools: BTreeSet<ToolName>,
        read_roots: Vec<String>,
        write_roots: Vec<String>,
        denied_read_prefixes: Vec<String>,
        max_tool_calls: u32,
        max_bytes_written: u64,
        max_duration_secs: u64,
        expires_at_ms: i64,
        parent_token_hash: Option<String>,
    ) -> OrcaResult<Self> {
        if token_id.trim().is_empty() || run_id.trim().is_empty() || task_id.trim().is_empty() {
            return Err(OrcaError::Validation(
                "CapToken token_id, run_id, and task_id must be non-empty".to_string(),
            ));
        }
        if max_tool_calls == 0 || max_duration_secs == 0 {
            return Err(OrcaError::Validation(
                "CapToken max_tool_calls and max_duration_secs must be > 0".to_string(),
            ));
        }
        let norm_reads = normalize_unique_paths(&read_roots)?;
        let norm_writes = normalize_unique_paths(&write_roots)?;
        let norm_denied = normalize_unique_paths(&denied_read_prefixes)?;

        if matches!(role, RoleKind::Auditor | RoleKind::Planner) {
            if allowed_tools.contains(&ToolName::EditInFrame) {
                return Err(OrcaError::CapabilityViolation(format!(
                    "role {role:?} is strictly read-only and cannot hold EditInFrame"
                )));
            }
            if !norm_writes.is_empty() {
                return Err(OrcaError::CapabilityViolation(format!(
                    "role {role:?} is strictly read-only and cannot hold write_roots"
                )));
            }
        }
        if matches!(role, RoleKind::Worker) && allowed_tools.contains(&ToolName::Admit) {
            return Err(OrcaError::CapabilityViolation(
                "worker role cannot hold Admit capability (separation of duties)".to_string(),
            ));
        }
        for w in &norm_writes {
            for denied in &norm_denied {
                if path_is_within(w, denied) {
                    return Err(OrcaError::CapabilityViolation(format!(
                        "write_root '{w}' overlaps denied_read_prefix '{denied}'"
                    )));
                }
            }
        }

        Ok(Self {
            token_id,
            run_id,
            task_id,
            role,
            allowed_tools,
            read_roots: norm_reads,
            write_roots: norm_writes,
            denied_read_prefixes: norm_denied,
            max_tool_calls,
            max_bytes_written,
            max_duration_secs,
            expires_at_ms,
            parent_token_hash,
        })
    }

    /// Deterministic cryptographic fingerprint of this capability token.
    pub fn digest(&self) -> String {
        let serialized = serde_json::to_vec(self).unwrap_or_default();
        sha256_parts(&[b"orca.cap_token.v1", &serialized])
    }

    /// Returns `true` iff this capability permits invoking `tool`.
    pub fn allows_tool(&self, tool: ToolName) -> bool {
        self.allowed_tools.contains(&tool)
    }

    /// Returns `true` iff `rel_path` is readable under this capability (`in read_roots` AND NOT in `denied_read_prefixes`).
    pub fn can_read(&self, raw_rel_path: &str) -> OrcaResult<bool> {
        let norm = normalize_rel_path(raw_rel_path)?;
        if self
            .denied_read_prefixes
            .iter()
            .any(|denied| path_is_within(&norm, denied))
        {
            return Ok(false);
        }
        Ok(self
            .read_roots
            .iter()
            .any(|root| path_is_within(&norm, root))
            || self
                .write_roots
                .iter()
                .any(|root| path_is_within(&norm, root)))
    }

    /// Returns `true` iff `rel_path` is writable under this capability (`EditInFrame` allowed AND `in write_roots` AND NOT denied).
    pub fn can_write(&self, raw_rel_path: &str) -> OrcaResult<bool> {
        if !self.allows_tool(ToolName::EditInFrame) {
            return Ok(false);
        }
        let norm = normalize_rel_path(raw_rel_path)?;
        if self
            .denied_read_prefixes
            .iter()
            .any(|denied| path_is_within(&norm, denied))
        {
            return Ok(false);
        }
        Ok(self
            .write_roots
            .iter()
            .any(|root| path_is_within(&norm, root)))
    }

    /// Checks whether the token has expired at `now_ms`.
    pub fn is_expired(&self, now_ms: i64) -> bool {
        now_ms > self.expires_at_ms
    }

    /// Monotone capability attenuation: derives a child token strictly narrower than or equal to `self`.
    ///
    /// Rejects any attempt to widen tools, read/write roots, budgets, expiration, or drop denied prefixes.
    pub fn attenuate(&self, req: AttenuationRequest) -> OrcaResult<CapToken> {
        // 1. Tools must be a subset of parent tools.
        for tool in &req.allowed_tools {
            if !self.allowed_tools.contains(tool) {
                return Err(OrcaError::CapabilityViolation(format!(
                    "attenuation rejected: child requested tool '{}' not held by parent '{}'",
                    tool.as_str(),
                    self.token_id
                )));
            }
        }

        // 2. Budgets & TTL must be monotonically non-increasing.
        if req.max_tool_calls > self.max_tool_calls {
            return Err(OrcaError::CapabilityViolation(format!(
                "attenuation rejected: child max_tool_calls ({}) exceeds parent ({})",
                req.max_tool_calls, self.max_tool_calls
            )));
        }
        if req.max_bytes_written > self.max_bytes_written {
            return Err(OrcaError::CapabilityViolation(format!(
                "attenuation rejected: child max_bytes_written ({}) exceeds parent ({})",
                req.max_bytes_written, self.max_bytes_written
            )));
        }
        if req.max_duration_secs > self.max_duration_secs {
            return Err(OrcaError::CapabilityViolation(format!(
                "attenuation rejected: child max_duration_secs ({}) exceeds parent ({})",
                req.max_duration_secs, self.max_duration_secs
            )));
        }
        if req.expires_at_ms > self.expires_at_ms {
            return Err(OrcaError::CapabilityViolation(format!(
                "attenuation rejected: child expires_at_ms ({}) exceeds parent ({})",
                req.expires_at_ms, self.expires_at_ms
            )));
        }

        // 3. Every child read_root must be contained in parent's read_roots (or write_roots) and not denied.
        let child_reads = normalize_unique_paths(&req.read_roots)?;
        for cr in &child_reads {
            if !self.can_read(cr)? {
                return Err(OrcaError::CapabilityViolation(format!(
                    "attenuation rejected: child read_root '{cr}' is outside parent read scope"
                )));
            }
        }

        // 4. Every child write_root must be contained in parent's write_roots.
        let child_writes = normalize_unique_paths(&req.write_roots)?;
        for cw in &child_writes {
            let parent_covers = self
                .write_roots
                .iter()
                .any(|pw| path_is_within(cw, pw));
            if !parent_covers {
                return Err(OrcaError::CapabilityViolation(format!(
                    "attenuation rejected: child write_root '{cw}' widens parent write scope"
                )));
            }
        }

        // 5. Denied prefixes can only grow monotonically (union of parent denied + child extra denied).
        let mut combined_denied = self.denied_read_prefixes.clone();
        combined_denied.extend(req.extra_denied_read_prefixes);

        CapToken::new(
            req.child_token_id,
            self.run_id.clone(),
            req.child_task_id,
            req.child_role,
            req.allowed_tools,
            child_reads,
            child_writes,
            combined_denied,
            req.max_tool_calls,
            req.max_bytes_written,
            req.max_duration_secs,
            req.expires_at_ms,
            Some(self.digest()),
        )
    }
}

fn normalize_unique_paths(paths: &[String]) -> OrcaResult<Vec<String>> {
    let mut set = BTreeSet::new();
    for p in paths {
        set.insert(normalize_rel_path(p)?);
    }
    Ok(set.into_iter().collect())
}
