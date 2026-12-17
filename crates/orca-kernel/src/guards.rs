use std::sync::Mutex;

use orca_engine::KernelEngine;
use orca_types::{CapToken, OrcaError, OrcaResult, ToolName, now_epoch_ms};

/// Class 1 Guard: Quantitative budget & expiration enforcement (`max_tool_calls`, `max_bytes_written`, `expires_at_ms`).
#[derive(Debug)]
pub struct QuantitativeGuard {
    max_tool_calls: u32,
    max_bytes_written: u64,
    expires_at_ms: i64,
    state: Mutex<QuantitativeUsage>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct QuantitativeUsage {
    pub calls_used: u32,
    pub bytes_written: u64,
}

impl QuantitativeGuard {
    pub fn from_token(token: &CapToken) -> Self {
        Self {
            max_tool_calls: token.max_tool_calls,
            max_bytes_written: token.max_bytes_written,
            expires_at_ms: token.expires_at_ms,
            state: Mutex::new(QuantitativeUsage::default()),
        }
    }

    /// Atomically reserves one tool call and optional write bytes, rejecting call `N+1`,
    /// write overflow, or expired capabilities.
    pub fn check_and_consume(&self, write_bytes: u64, now_ms: i64) -> OrcaResult<QuantitativeUsage> {
        if now_ms > self.expires_at_ms {
            return Err(OrcaError::GuardBlocked {
                guard: "quantitative".to_string(),
                reason: format!("capability token expired at {}", self.expires_at_ms),
            });
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| OrcaError::Internal("quantitative guard mutex poisoned".to_string()))?;

        if guard.calls_used >= self.max_tool_calls {
            return Err(OrcaError::GuardBlocked {
                guard: "quantitative".to_string(),
                reason: format!(
                    "tool call budget exhausted ({}/{})",
                    guard.calls_used, self.max_tool_calls
                ),
            });
        }
        let next_bytes = guard.bytes_written.saturating_add(write_bytes);
        if next_bytes > self.max_bytes_written {
            return Err(OrcaError::GuardBlocked {
                guard: "quantitative".to_string(),
                reason: format!(
                    "write byte budget exceeded ({next_bytes} > {})",
                    self.max_bytes_written
                ),
            });
        }

        guard.calls_used += 1;
        guard.bytes_written = next_bytes;
        Ok(*guard)
    }

    pub fn usage(&self) -> QuantitativeUsage {
        self.state.lock().map(|g| *g).unwrap_or_default()
    }
}

/// Class 2 Guard: Contextual capability & Separation-Logic frame boundary check.
pub struct ContextualGuard;

impl ContextualGuard {
    pub fn check_tool(token: &CapToken, tool: ToolName) -> OrcaResult<()> {
        if !token.allows_tool(tool) {
            return Err(OrcaError::GuardBlocked {
                guard: "contextual".to_string(),
                reason: format!(
                    "role {:?} token '{}' is not permitted to invoke tool '{}'",
                    token.role,
                    token.token_id,
                    tool.as_str()
                ),
            });
        }
        Ok(())
    }

    pub fn check_read(token: &CapToken, rel_path: &str) -> OrcaResult<()> {
        if !token.can_read(rel_path)? {
            return Err(OrcaError::GuardBlocked {
                guard: "contextual".to_string(),
                reason: format!(
                    "read denied for path '{rel_path}' under token '{}' (outside read_roots or inside denied_read_prefixes)",
                    token.token_id
                ),
            });
        }
        Ok(())
    }

    pub fn check_write(token: &CapToken, rel_path: &str) -> OrcaResult<()> {
        if !token.can_write(rel_path)? {
            return Err(OrcaError::GuardBlocked {
                guard: "contextual".to_string(),
                reason: format!(
                    "write denied for path '{rel_path}' under token '{}' (outside write_roots or read-only role)",
                    token.token_id
                ),
            });
        }
        Ok(())
    }
}

/// Class 3 Guard: Qualitative static scanner blocking destructive commands and embedded secrets.
pub struct QualitativeGuard;

const DESTRUCTIVE_PATTERNS: &[&str] = &[
    "rm -rf /",
    "rm -rf ~",
    "git push --force",
    "git push -f",
    "git reset --hard origin",
    "mkfs.",
    "dd if=",
    ":(){ :|:& };:",
    "chmod -R 777 /",
];

const SECRET_PATTERNS: &[&str] = &[
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "AKIA",
    "ghp_",
    "gho_",
    "sk-live-",
    "sk-ant-",
];

impl QualitativeGuard {
    /// Rejects payloads containing destructive shell primitives or leaked private keys/API tokens.
    pub fn inspect_text(label: &str, text: &str) -> OrcaResult<()> {
        for pat in DESTRUCTIVE_PATTERNS {
            if text.contains(pat) {
                return Err(OrcaError::GuardBlocked {
                    guard: "qualitative".to_string(),
                    reason: format!("{label} contains forbidden destructive pattern '{pat}'"),
                });
            }
        }
        for secret in SECRET_PATTERNS {
            if contains_secret_marker(text, secret) {
                return Err(OrcaError::GuardBlocked {
                    guard: "qualitative".to_string(),
                    reason: format!("{label} contains suspected secret material matching '{secret}'"),
                });
            }
        }
        Ok(())
    }

    /// Inspects a command vector (program + args) for destructive patterns or secret leakage.
    pub fn inspect_command(command: &[String]) -> OrcaResult<()> {
        if command.is_empty() {
            return Err(OrcaError::GuardBlocked {
                guard: "qualitative".to_string(),
                reason: "empty command rejected".to_string(),
            });
        }
        let joined = command.join(" ");
        Self::inspect_text("command", &joined)?;
        if joined.contains("curl ") && joined.contains("| sh") {
            return Err(OrcaError::GuardBlocked {
                guard: "qualitative".to_string(),
                reason: "piped remote shell execution ('curl ... | sh') blocked".to_string(),
            });
        }
        Ok(())
    }
}

fn contains_secret_marker(text: &str, marker: &str) -> bool {
    if marker == "AKIA" {
        // Match realistic AWS Access Key ID shape: AKIA + 16 uppercase alphanumerics.
        for (idx, _) in text.match_indices("AKIA") {
            let tail = &text[idx + 4..];
            let count = tail
                .chars()
                .take(16)
                .filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                .count();
            if count == 16 {
                return true;
            }
        }
        return false;
    }
    if marker == "ghp_" || marker == "gho_" || marker == "sk-live-" || marker == "sk-ant-" {
        for (idx, _) in text.match_indices(marker) {
            let tail = &text[idx + marker.len()..];
            let token_len = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if token_len >= 12 {
                return true;
            }
        }
        return false;
    }
    text.contains(marker)
}

/// Class 4 Guard: Action-hash & expiry-bound Human Gate verifier backed by `KernelEngine`.
pub struct HumanGateGuard;

impl HumanGateGuard {
    pub fn verify_approved(
        engine: &KernelEngine,
        gate_id: &str,
        expected_action_hash: &str,
    ) -> OrcaResult<()> {
        engine.assert_human_gate_approved(gate_id, expected_action_hash, now_epoch_ms())?;
        Ok(())
    }
}
