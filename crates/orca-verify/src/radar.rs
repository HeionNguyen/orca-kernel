use std::fs;
use std::path::Path;

use orca_types::{FindingSeverity, OrcaResult, RadarClass, RadarFinding, RadarPolicy, glob_match};

/// Scans a single Rust source file with the 0-Token Static Radar using the repo-agnostic neutral policy.
pub fn scan_source_for_radar(rel_path: &str, source: &str) -> Vec<RadarFinding> {
    scan_source_with_policy(rel_path, source, &RadarPolicy::default())
}

/// Scans a single Rust source file with the 0-Token Static Radar parameterized by declarative `RadarPolicy`.
///
/// Separation of Mechanism from Policy (Lampson 1974):
/// - Generic safety mechanisms (prod panics, unsafe RT/SHM patterns, secret markers, wildcard arms)
///   are evaluated when enabled in `policy`.
/// - Repo-specific architectural invariants (`entrypoint_limits`, `forbidden_imports`, `critical_rt_paths`)
///   come exclusively from `policy` (loaded from `.orca/policy.toml`) — zero project hardcoding in the kernel.
pub fn scan_source_with_policy(
    rel_path: &str,
    source: &str,
    policy: &RadarPolicy,
) -> Vec<RadarFinding> {
    let mut findings = Vec::new();
    let is_test_file = rel_path.contains("/tests/")
        || rel_path.starts_with("tests/")
        || rel_path.ends_with("_test.rs");
    let is_rt_file = policy
        .critical_rt_paths
        .iter()
        .any(|pat| glob_match(pat, rel_path));

    let lines: Vec<&str> = source.lines().collect();

    // Policy-driven entrypoint / file line limits (replaces hardcoded 150L constant).
    for limit_rule in &policy.entrypoint_limits {
        if glob_match(&limit_rule.path_pattern, rel_path) && lines.len() > limit_rule.max_lines {
            let reason = if limit_rule.reason.trim().is_empty() {
                format!(
                    "entrypoint exceeds policy limit ({} > {} lines)",
                    lines.len(),
                    limit_rule.max_lines
                )
            } else {
                format!(
                    "{} ({} > {} lines)",
                    limit_rule.reason,
                    lines.len(),
                    limit_rule.max_lines
                )
            };
            findings.push(RadarFinding {
                rule_id: "RADAR-ENTRYPOINT-BLOAT".to_string(),
                class: RadarClass::ScopeOrBoundaryBreach,
                severity: limit_rule.severity,
                rel_path: rel_path.to_string(),
                line: u32::try_from(lines.len()).unwrap_or(u32::MAX),
                enclosing: Some(
                    Path::new(rel_path)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| rel_path.to_string()),
                ),
                snippet: format!(
                    "line_count = {} (policy limit = {})",
                    lines.len(),
                    limit_rule.max_lines
                ),
                message: reason,
            });
        }
    }

    // Track `#[cfg(test)]` module depth so unit tests inside `src/*.rs` do not trigger false positives.
    let mut in_cfg_test = false;
    let mut pending_cfg_test = false;
    let mut cfg_test_brace_depth: i32 = 0;

    // Pre-filter forbidden import rules that match this file path.
    let active_import_rules: Vec<_> = policy
        .forbidden_imports
        .iter()
        .filter(|rule| {
            rule.path_patterns
                .iter()
                .any(|pat| glob_match(pat, rel_path))
        })
        .collect();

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
        if policy.check_hardcoded_secrets
            && let Some(marker) = detect_secret_marker(trimmed)
        {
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
        if policy.check_prod_panics {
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
                        message: format!(
                            "forbidden panic primitive `{label}` in non-test production code"
                        ),
                    });
                }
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

        // Class 3: Hard Real-Time / Blocking primitives in policy-declared `critical_rt_paths`.
        if is_rt_file {
            for (pat, msg) in [
                ("Mutex::", "blocking Mutex in real-time critical path"),
                ("RwLock::", "blocking RwLock in real-time critical path"),
                ("thread::sleep", "thread::sleep in real-time critical path"),
                ("Box::new(", "heap allocation `Box::new` in real-time critical path"),
                ("Vec::push(", "heap growth `Vec::push` in real-time critical path"),
                ("println!(", "stdout syscall `println!` in real-time critical path"),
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
        if policy.check_wildcard_arms
            && (code_only.starts_with("_ =>") || code_only.contains(" _ =>"))
        {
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

        // Class 6B: Policy-driven architectural import-boundary checks (zero hardcoded crate names!).
        if !active_import_rules.is_empty() && code_only.starts_with("use ") {
            for rule in &active_import_rules {
                for forbidden in &rule.forbidden_prefixes {
                    if code_only.contains(forbidden.as_str()) {
                        let msg = if rule.reason.trim().is_empty() {
                            format!("import `{forbidden}` violates workspace boundary policy")
                        } else {
                            format!("import `{forbidden}` violates policy: {}", rule.reason)
                        };
                        findings.push(RadarFinding {
                            rule_id: rule.rule_id.clone(),
                            class: RadarClass::ScopeOrBoundaryBreach,
                            severity: rule.severity,
                            rel_path: rel_path.to_string(),
                            line: line_no,
                            enclosing: None,
                            snippet: trimmed.to_string(),
                            message: msg,
                        });
                    }
                }
            }
        }
    }

    findings
}

/// Scans a list of workspace-relative `.rs` files under `repo_root` using the neutral default policy.
pub fn scan_workspace_paths_for_radar(
    repo_root: &Path,
    rel_paths: &[String],
) -> OrcaResult<Vec<RadarFinding>> {
    scan_workspace_paths_with_policy(repo_root, rel_paths, &RadarPolicy::default())
}

/// Scans a list of workspace-relative `.rs` files under `repo_root` with a declarative `RadarPolicy`.
pub fn scan_workspace_paths_with_policy(
    repo_root: &Path,
    rel_paths: &[String],
    policy: &RadarPolicy,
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
        all.extend(scan_source_with_policy(rel, &src, policy));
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
