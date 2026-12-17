use std::path::{Component, Path};

use sha2::{Digest, Sha256};

use crate::error::{OrcaError, OrcaResult};

/// Lowercase hexadecimal SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

/// Lowercase hexadecimal SHA-256 digest of a UTF-8 string.
pub fn sha256_str(input: &str) -> String {
    sha256_hex(input.as_bytes())
}

/// Domain-separated SHA-256 digest across ordered byte slices (length-prefixed to avoid ambiguity).
pub fn sha256_parts(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        let len = part.len() as u64;
        hasher.update(len.to_be_bytes());
        hasher.update(part);
    }
    hex_encode(&hasher.finalize())
}

/// Zero-dependency lowercase hex encoder.
pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Normalizes a workspace-relative path, rejecting absolute paths, NUL bytes, and parent (`..`) traversal.
///
/// Trailing slashes are stripped so directory prefixes match consistently via boundary-aware comparison.
pub fn normalize_rel_path(raw: &str) -> OrcaResult<String> {
    if raw.is_empty() {
        return Err(OrcaError::Validation("path cannot be empty".to_string()));
    }
    if raw.contains('\0') {
        return Err(OrcaError::Validation(
            "path cannot contain NUL byte".to_string(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OrcaError::Validation(
            "path cannot be whitespace-only".to_string(),
        ));
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return Err(OrcaError::Validation(format!(
            "path must be workspace-relative, got absolute path '{trimmed}'"
        )));
    }
    let mut segments: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(os_seg) => {
                let seg = os_seg.to_str().ok_or_else(|| {
                    OrcaError::Validation(format!("path contains non-UTF-8 segment: '{trimmed}'"))
                })?;
                if !seg.is_empty() {
                    segments.push(seg.to_string());
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(OrcaError::Validation(format!(
                    "path traversal or non-relative prefix rejected: '{trimmed}'"
                )));
            }
        }
    }
    if segments.is_empty() {
        return Ok(".".to_string());
    }
    Ok(segments.join("/"))
}

/// Boundary-aware prefix containment: returns `true` iff `candidate` equals `prefix`
/// or is strictly nested inside directory `prefix` (or `prefix == "."`).
pub fn path_is_within(candidate: &str, prefix: &str) -> bool {
    if prefix == "." {
        return true;
    }
    if candidate == prefix {
        return true;
    }
    candidate
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` iff two normalized relative paths overlap (either equals or one is an ancestor of the other).
pub fn paths_overlap(a: &str, b: &str) -> bool {
    path_is_within(a, b) || path_is_within(b, a)
}

/// Current UNIX epoch timestamp in milliseconds without panicking on clock skew.
pub fn now_epoch_ms() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}
