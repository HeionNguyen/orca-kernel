use thiserror::Error;

/// Canonical typed error hierarchy shared across all `orca-nextgen` crates.
#[derive(Debug, Error)]
pub enum OrcaError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("policy violation: {0}")]
    PolicyViolation(String),

    #[error("capability violation: {0}")]
    CapabilityViolation(String),

    #[error("frame disjointness violation: {0}")]
    FrameViolation(String),

    #[error("contract error: {0}")]
    ContractError(String),

    #[error("idempotency conflict for key '{key}': payload hash mismatch")]
    IdempotencyConflict { key: String },

    #[error("sandbox confinement violation: {0}")]
    SandboxViolation(String),

    #[error("guardrail blocked action ({guard}): {reason}")]
    GuardBlocked { guard: String, reason: String },

    #[error("human gate required or invalid: {0}")]
    HumanGateError(String),

    #[error("ledger error: {0}")]
    Ledger(String),

    #[error("verification error: {0}")]
    Verification(String),

    #[error("substrate I/O error: {0}")]
    Io(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("serialization error: {0}")]
    Serde(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl From<std::io::Error> for OrcaError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

impl From<serde_json::Error> for OrcaError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serde(value.to_string())
    }
}

pub type OrcaResult<T> = Result<T, OrcaError>;
