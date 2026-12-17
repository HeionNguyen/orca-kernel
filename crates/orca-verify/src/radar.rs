use std::fs;
use std::path::Path;

use orca_types::{FindingSeverity, OrcaResult, RadarClass, RadarFinding};

/// Maximum line count allowed for thin application entrypoint `*-app/src/main.rs`.
const MAX_APP_ENTRYPOINT_LINES: usize = 150;

/// Scans a single Rust source file with the 6-Class 0-Token Static Radar (`S-VAA` Tier A).
///
/// Deterministically skips `#[cfg(test)]` blocks and `tests/` files for production-only panic/RT rules,
/// while enforcing secret scanning across all files.
pub fn scan_source_for_radar(rel_path: &str, source: &str) -> Vec<RadarFinding> {
    let mut findings = Vec::new();
    let is_test_file = rel_path.contains("/tests/")
        || rel_path.starts_with("tests/")
        || rel_path.ends_with("_test.rs");
    let is_rt_file = rel_path.contains("/src/rt/") || rel_path.contains("/rt/");
    let is_ui_file = rel_path.contains("-ui/") || rel_path.contains("-workspace/");
    let is_app_main = rel_path.ends_with("-app/src/main.rs");

    let lines: Vec<&str> = source.lines().collect();

    // Class 6A: Thin binary glue entrypoint invariant (`main.rs <= 150 lines`).
    if is_app_main && lines.len() > MAX_APP_ENTRYPOINT_LINES {
        findings.push(RadarFinding {
            rule_id: "RADAR-ENTRYPOINT-BLOAT".to_string(),
            class: RadarClass::ScopeOrBoundaryBreach,
            severity: FindingSeverity::P1,
            rel_path: rel_path.to_string(),
            line: u32::try_from(lines.len()).unwrap_or(u32::MAX),
            enclosing: Some("main.rs".to_string()),
            snippet: format!("line_count = {} (limit = {MAX_APP_ENTRYPOINT_LINES})", lines.len()),
            message: format!(
                "thin binary glue entrypoint exceeds {MAX_APP_ENTRYPOINT_LINES}-line architectural limit ({} lines)",
                lines.len()
            ),
        });
    }

    // Track `#[cfg(test)]` module depth so unit tests inside `src/*.rs` do not trigger false positives.
    let mut in_cfg_test = false;
    let mut pending_cfg_test = false;
    let mut cfg_test_brace_depth: i32 = 0;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let trimmed = raw_line.trim();
        let code_only = strip_line_comment(trimmed);

        if trimmed.starts_with("#[cfg(test)]") {
            pending_cfg_test = true;
            continue;
        }
        if pending_cfg_test {
            if code_only.contains('{') {
                in_cfg_test = true;
                pending_cfg_test = false;
                cfg_test_brace_depth = brace_delta(code_only);
                if cfg_test_brace_depth <= 0 {
                    in_cfg_test = false;
                }
                continue;
            } else if code_only.ends_with(';') {
                pending_cfg_test = false;
                continue;
            }
        } else if in_cfg_test {
            cfg_test_brace_depth += brace_delta(code_only);
            if cfg_test_brace_depth <= 0 {
                in_cfg_test = false;
            }
        }

        // Class 4: Secret leak detection (applies to ALL files, including tests).
        if let Some(marker) = detect_secret_marker(trimmed) {
            findings.push(RadarFinding {
                rule_id: "RADAR-SECRET-LEAK".to_string(),
                class: RadarClass::SecretLeak,
                severity: FindingSeverity::P0,
                rel_path: rel_path.to_string(),
                line: line_no,
                enclosing: None,
                snippet: "[redacted secret pattern]".to_string(),
                message: format!("suspected credential or private key marker '{marker}' found"),
            });
        }

        if is_test_file || in_cfg_test || code_only.is_empty() {
            continue;
        }

        // Class 1: Zero panics in production Rust code.
        for (pat, label) in [
            (".unwrap()", ".unwrap()"),
            (".expect(", ".expect(...)"),
            ("panic!(", "panic!(...)"),
            ("todo!(", "todo!(...)"),
            ("unimplemented!(", "unimplemented!(...)"),
            ("dbg!(", "dbg!(...)"),
        ] {
            if code_only.contains(pat) {
                findings.push(RadarFinding {
                    rule_id: "RADAR-PROD-PANIC".to_string(),
                    class: RadarClass::PanicInProd,
                    severity: FindingSeverity::P0,
                    rel_path: rel_path.to_string(),
                    line: line_no,
                    enclosing: None,
                    snippet: trimmed.to_string(),
                    message: format!("forbidden panic primitive `{label}` in non-test production code"),
                });
            }
        }

        // Class 2: Unsafe SHM aliasing, raw zeroing on shared/atomic memory, and broken lockless claim.
        if code_only.contains("ptr::write_bytes") || code_only.contains("std::mem::zeroed") {
            findings.push(RadarFinding {
                rule_id: "RADAR-UNSAFE-ZERO".to_string(),
                class: RadarClass::UnsafeAliasingOrZeroing,
                severity: FindingSeverity::P0,
                rel_path: rel_path.to_string(),
                line: line_no,
                enclosing: None,
                snippet: trimmed.to_string(),
                message: "unsafe raw memory zeroing (`ptr::write_bytes`/`zeroed`) risks UB on live Atomic/SHM memory".to_string(),
            });
        }
        if (code_only.contains("&mut *") || code_only.contains("as *mut"))
            && (code_only.contains("shm") || code_only.contains("Shm") || is_rt_file)
        {
            findings.push(RadarFinding {
                rule_id: "RADAR-SHM-ALIAS".to_string(),
                class: RadarClass::UnsafeAliasingOrZeroing,
                severity: FindingSeverity::P0,
                rel_path: rel_path.to_string(),
                line: line_no,
                enclosing: None,
                snippet: trimmed.to_string(),
                message: "potential aliased `&mut`/raw mutable pointer cast on shared RT/SHM buffer".to_string(),
            });
        }
        if code_only.contains("fetch_add")
            && (code_only.contains("in_use")
                || code_only.contains("busy")
                || code_only.contains("claim")
                || code_only.contains("lock")
                || is_rt_file)
        {
            findings.push(RadarFinding {
                rule_id: "RADAR-RT-FETCH-ADD-CLAIM".to_string(),
                class: RadarClass::UnsafeAliasingOrZeroing,
                severity: FindingSeverity::P0,
                rel_path: rel_path.to_string(),
                line: line_no,
                enclosing: None,
                snippet: trimmed.to_string(),
                message: "atomic `fetch_add` used for slot/lock claim; prefer `compare_exchange(0, 1)` to prevent aliasing UB".to_string(),
            });
        }

        // Class 3: Hard Real-Time Audio / Blocking primitives in `src/rt/**`.
        if is_rt_file {
            for (pat, msg) in [
                ("Mutex::", "blocking Mutex in real-time audio path"),
                ("RwLock::", "blocking RwLock in real-time audio path"),
                ("thread::sleep", "thread::sleep in real-time audio path"),
                ("Box::new(", "heap allocation `Box::new` in real-time audio path"),
                ("Vec::push(", "heap growth `Vec::push` in real-time audio path"),
                ("println!(", "stdout syscall `println!` in real-time audio path"),
            ] {
                if code_only.contains(pat) {
                    findings.push(RadarFinding {
                        rule_id: "RADAR-RT-ALLOC-OR-BLOCK".to_string(),
                        class: RadarClass::BlockingInAsyncOrRt,
                        severity: FindingSeverity::P0,
                        rel_path: rel_path.to_string(),
                        line: line_no,
                        enclosing: None,
                        snippet: trimmed.to_string(),
                        message: msg.to_string(),
                    });
                }
            }
        }

        // Class 5: Wildcard match arm omission (`_ =>`).
        if code_only.starts_with("_ =>") || code_only.contains(" _ =>") {
            findings.push(RadarFinding {
                rule_id: "RADAR-WILDCARD-ARM".to_string(),
                class: RadarClass::WildcardOmission,
                severity: FindingSeverity::P2,
                rel_path: rel_path.to_string(),
                line: line_no,
                enclosing: None,
                snippet: trimmed.to_string(),
                message: "wildcard match arm `_ =>` may silently swallow newly added enum variants".to_string(),
            });
        }

        // Class 6B: Strict UI -> Backend layer inversion check.
        if is_ui_file && code_only.starts_with("use ") {
            for forbidden in [
                "cpal::",
                "midir::",
                "clack_host::",
                "rusqlite::",
                "isor_engine::",
                "isor_session::",
                "isor_plugin_host::",
                "isor_plugin_bridge::",
            ] {
                if code_only.contains(forbidden) {
                    findings.push(RadarFinding {
                        rule_id: "RADAR-LAYER-INVERSION".to_string(),
                        class: RadarClass::ScopeOrBoundaryBreach,
                        severity: FindingSeverity::P0,
                        rel_path: rel_path.to_string(),
                        line: line_no,
                        enclosing: None,
                        snippet: trimmed.to_string(),
                        message: format!(
                            "UI crate directly imports forbidden backend/FFI crate `{forbidden}`"
                        ),
                    });
                }
            }
        }
    }

    findings
}

/// Scans a list of workspace-relative `.rs` files under `repo_root` with the 6-Class Static Radar.
pub fn scan_workspace_paths_for_radar(
    repo_root: &Path,
    rel_paths: &[String],
) -> OrcaResult<Vec<RadarFinding>> {
    let mut all = Vec::new();
    for rel in rel_paths {
        if !rel.ends_with(".rs") {
            continue;
        }
        let abs = repo_root.join(rel);
        if !abs.is_file() {
            continue;
        }
        let src = fs::read_to_string(&abs)?;
        all.extend(scan_source_for_radar(rel, &src));
    }
    Ok(all)
}

fn strip_line_comment(trimmed: &str) -> &str {
    if trimmed.starts_with("//") {
        return "";
    }
    match trimmed.find("//") {
        Some(idx) => {
            // Avoid truncating string literals containing "://".
            if idx > 0 && trimmed.as_bytes().get(idx - 1) == Some(&b':') {
                trimmed
            } else {
                trimmed[..idx].trim_end()
            }
        }
        None => trimmed,
    }
}

fn brace_delta(code: &str) -> i32 {
    let mut delta = 0i32;
    for ch in code.chars() {
        match ch {
            '{' => delta += 1,
            '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn detect_secret_marker(text: &str) -> Option<&'static str> {
    for pat in [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ] {
        if text.contains(pat) {
            return Some(pat);
        }
    }
    for (idx, _) in text.match_indices("AKIA") {
        let tail = &text[idx + 4..];
        let count = tail
            .chars()
            .take(16)
            .filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            .count();
        if count == 16 {
            return Some("AKIA...");
        }
    }
    for pat in ["ghp_", "gho_", "sk-live-", "sk-ant-"] {
        for (idx, _) in text.match_indices(pat) {
            let tail = &text[idx + pat.len()..];
            let len = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if len >= 12 {
                return Some(pat);
            }
        }
    }
    None
}
