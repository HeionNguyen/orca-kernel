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

/// Pure-Rust RFC 2104 HMAC-SHA256 returning a lowercase 64-character hexadecimal digest.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let mut key_hasher = Sha256::new();
        key_hasher.update(key);
        let hashed = key_hasher.finalize();
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex_encode(&outer.finalize())
}

/// Constant-time byte-slice comparison preventing timing side-channels on HMAC verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vectors() {
        // RFC 4231 Case 1: key = 20x 0x0b, data = "Hi There"
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Case 6: long key (> 64 bytes, 131x 0xaa)
        let key6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(&key6, b"Test Using Larger Than Block-Size Key - Hash Key First"),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
    }
}
