use orca_substrate::{
    HermeticBuildEnv, SandboxMode, SandboxPolicy, SlotHandle, run_sandboxed_command,
};
use orca_types::{ConfinementTier, OracleEvidence, OracleSpec, OrcaError, OrcaResult, sha256_str};

const MAX_EXCERPT_BYTES: usize = 2048;

/// Detached Activity Runner (`S-VAA` Block 5): runs deterministic verification oracles
/// inside a hermetic CoW slot without blocking the engine coordinator loop.
#[derive(Debug, Clone)]
pub struct DetachedActivityRunner {
    pub sandbox_mode: SandboxMode,
    pub offline: bool,
}

impl DetachedActivityRunner {
    pub fn new(sandbox_mode: SandboxMode, offline: bool) -> Self {
        Self {
            sandbox_mode,
            offline,
        }
    }

    /// Executes a single `OracleSpec` in `slot` under read-only/contracted frame confinement
    /// and returns a tamper-evident `OracleEvidence` record plus the effective `ConfinementTier`.
    pub async fn run_oracle(
        &self,
        slot: &SlotHandle,
        oracle: &OracleSpec,
        write_footprint: &[String],
        denied_read_prefixes: &[String],
    ) -> OrcaResult<(OracleEvidence, ConfinementTier)> {
        let Some((program, args)) = oracle.command.split_first() else {
            return Err(OrcaError::Verification(format!(
                "oracle '{}' has empty command",
                oracle.oracle_id
            )));
        };

        let env = HermeticBuildEnv::for_slot(slot, self.offline);
        let policy = SandboxPolicy {
            slot_root: slot.slot_root.clone(),
            tmp_dir: slot.tmp_dir.clone(),
            write_footprint: write_footprint.to_vec(),
            denied_read_prefixes: if oracle.is_held_out {
                // Held-out verifier is permitted to read held-out tests; workers are not.
                Vec::new()
            } else {
                denied_read_prefixes.to_vec()
            },
            allow_network: !self.offline,
            timeout_secs: oracle.timeout_secs,
            mode: self.sandbox_mode,
        };

        let out = run_sandboxed_command(&policy, program, args, &env.env_vars).await?;
        let evidence = OracleEvidence {
            oracle_id: oracle.oracle_id.clone(),
            command: oracle.command.clone(),
            is_held_out: oracle.is_held_out,
            exit_code: out.exit_code,
            passed: out.exit_code == 0,
            duration_ms: out.duration_ms,
            stdout_sha256: sha256_str(&out.stdout),
            stderr_sha256: sha256_str(&out.stderr),
            stdout_excerpt: truncate_utf8(&out.stdout, MAX_EXCERPT_BYTES),
            stderr_excerpt: truncate_utf8(&out.stderr, MAX_EXCERPT_BYTES),
        };
        Ok((evidence, out.confinement_tier))
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &s[..end])
}
