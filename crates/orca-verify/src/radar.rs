use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use orca_types::{
    FindingSeverity, OrcaResult, RadarClass, RadarFinding, RadarPolicy, WorkspaceDagSnapshot,
    WorkspacePolicy, glob_match,
};
use ra_ap_syntax::ast::{self, HasAttrs};
use ra_ap_syntax::{AstNode, Edition, SourceFile, SyntaxNode, WalkEvent};

/// Scans a single Rust source file with the 0-Token Static Radar using the repo-agnostic neutral policy.
pub fn scan_source_for_radar(rel_path: &str, source: &str) -> Vec<RadarFinding> {
    scan_source_with_policy(rel_path, source, &RadarPolicy::default())
}

/// Scans a single Rust source file with the Compiler-Grade `ra_ap_syntax` CST Radar (`v0.7.0`).
///
/// Separation of Mechanism from Policy (Lampson 1974) + Syntactic Soundness:
/// - Parses `.rs` source into a lossless Rust 2024 CST via `ra_ap_syntax::SourceFile::parse`.
/// - Prunes `#[cfg(test)]` / `#[test]` AST subtrees cleanly (zero fragile brace counting).
/// - Evaluates panics, unsafe zeroing/aliasing, RT blocking/alloc, wildcard match arms, and
///   multi-line/grouped `use` trees strictly over real AST nodes (zero string-literal or comment false positives).
/// - Secret leak scanning intentionally inspects all text (including string literals and tests).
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

    // Policy-driven entrypoint / file line limits.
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

    // Class 4: Secret leak detection scans ALL lines including string literals and tests.
    if policy.check_hardcoded_secrets {
        for (idx, raw_line) in lines.iter().enumerate() {
            if let Some(marker) = detect_secret_marker(raw_line) {
                findings.push(RadarFinding {
                    rule_id: "RADAR-SECRET-LEAK".to_string(),
                    class: RadarClass::SecretLeak,
                    severity: FindingSeverity::P0,
                    rel_path: rel_path.to_string(),
                    line: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                    enclosing: None,
                    snippet: "[redacted secret pattern]".to_string(),
                    message: format!("suspected credential or private key marker '{marker}' found"),
                });
            }
        }
    }

    if is_test_file {
        return findings;
    }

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

    let parsed = SourceFile::parse(source, Edition::Edition2024);
    let root = parsed.syntax_node();
    let line_index = LineIndex::new(source);

    let mut preorder = root.preorder();
    while let Some(event) = preorder.next() {
        let WalkEvent::Enter(node) = event else {
            continue;
        };

        // Prune `#[cfg(test)]` / `#[test]` AST subtrees cleanly.
        if is_test_only_syntax_node(&node) {
            preorder.skip_subtree();
            continue;
        }

        // Class 1 & Class 2: Method calls (`.unwrap()`, `.expect()`, `.fetch_add(...)`).
        if let Some(method_call) = ast::MethodCallExpr::cast(node.clone())
            && let Some(name_ref) = method_call.name_ref()
        {
            let method = name_ref.text();
            let method_str: &str = method;
            let line = line_index.line_of_offset(usize::from(node.text_range().start()));
            let snippet = line_snippet(&lines, line);

            if policy.check_prod_panics && matches!(method_str, "unwrap" | "expect") {
                let label = if method_str == "unwrap" {
                    ".unwrap()"
                } else {
                    ".expect(...)"
                };
                findings.push(RadarFinding {
                    rule_id: "RADAR-PROD-PANIC".to_string(),
                    class: RadarClass::PanicInProd,
                    severity: FindingSeverity::P0,
                    rel_path: rel_path.to_string(),
                    line,
                    enclosing: None,
                    snippet: snippet.clone(),
                    message: format!(
                        "forbidden panic primitive `{label}` in non-test production code"
                    ),
                });
            }

            if method_str == "fetch_add" {
                let recv_text = method_call
                    .receiver()
                    .map(|r| r.syntax().text().to_string())
                    .unwrap_or_default();
                if is_rt_file
                    || recv_text.contains("in_use")
                    || recv_text.contains("busy")
                    || recv_text.contains("claim")
                    || recv_text.contains("lock")
                {
                    findings.push(RadarFinding {
                        rule_id: "RADAR-RT-FETCH-ADD-CLAIM".to_string(),
                        class: RadarClass::UnsafeAliasingOrZeroing,
                        severity: FindingSeverity::P0,
                        rel_path: rel_path.to_string(),
                        line,
                        enclosing: None,
                        snippet,
                        message: "atomic `fetch_add` used for slot/lock claim; prefer `compare_exchange(0, 1)` to prevent aliasing UB".to_string(),
                    });
                }
            }
            continue;
        }

        // Class 1 & Class 3: Macro invocations (`panic!`, `todo!`, `unimplemented!`, `dbg!`, RT `println!`).
        if let Some(macro_call) = ast::MacroCall::cast(node.clone())
            && let Some(path) = macro_call.path()
        {
            let macro_name = last_path_segment(&path);
            let line = line_index.line_of_offset(usize::from(node.text_range().start()));
            let snippet = line_snippet(&lines, line);

            if policy.check_prod_panics
                && matches!(
                    macro_name.as_str(),
                    "panic" | "todo" | "unimplemented" | "dbg"
                )
            {
                findings.push(RadarFinding {
                    rule_id: "RADAR-PROD-PANIC".to_string(),
                    class: RadarClass::PanicInProd,
                    severity: FindingSeverity::P0,
                    rel_path: rel_path.to_string(),
                    line,
                    enclosing: None,
                    snippet: snippet.clone(),
                    message: format!(
                        "forbidden panic primitive `{macro_name}!(...)` in non-test production code"
                    ),
                });
            }

            if is_rt_file && matches!(macro_name.as_str(), "println" | "eprintln" | "print") {
                findings.push(RadarFinding {
                    rule_id: "RADAR-RT-ALLOC-OR-BLOCK".to_string(),
                    class: RadarClass::BlockingInAsyncOrRt,
                    severity: FindingSeverity::P0,
                    rel_path: rel_path.to_string(),
                    line,
                    enclosing: None,
                    snippet,
                    message: format!("stdout/stderr syscall `{macro_name}!` in real-time critical path"),
                });
            }
            continue;
        }

        // Class 2 & Class 3: Path expressions (`ptr::write_bytes`, `mem::zeroed`, RT `Mutex::`, `Box::new`, `Vec::push`, `thread::sleep`).
        if let Some(path_expr) = ast::PathExpr::cast(node.clone())
            && let Some(path) = path_expr.path()
        {
            let compact = compact_path(&path);
            let line = line_index.line_of_offset(usize::from(node.text_range().start()));
            let snippet = line_snippet(&lines, line);

            if compact.ends_with("ptr::write_bytes") || compact.ends_with("mem::zeroed") {
                findings.push(RadarFinding {
                    rule_id: "RADAR-UNSAFE-ZERO".to_string(),
                    class: RadarClass::UnsafeAliasingOrZeroing,
                    severity: FindingSeverity::P0,
                    rel_path: rel_path.to_string(),
                    line,
                    enclosing: None,
                    snippet: snippet.clone(),
                    message: "unsafe raw memory zeroing (`ptr::write_bytes`/`mem::zeroed`) risks UB on live Atomic/shared memory".to_string(),
                });
            }

            if is_rt_file {
                let rt_violation = if compact.contains("Mutex::") {
                    Some("blocking Mutex in real-time critical path")
                } else if compact.contains("RwLock::") {
                    Some("blocking RwLock in real-time critical path")
                } else if compact.ends_with("thread::sleep") {
                    Some("thread::sleep in real-time critical path")
                } else if compact.ends_with("Box::new") {
                    Some("heap allocation `Box::new` in real-time critical path")
                } else if compact.ends_with("Vec::push") {
                    Some("heap growth `Vec::push` in real-time critical path")
                } else {
                    None
                };

                if let Some(msg) = rt_violation {
                    findings.push(RadarFinding {
                        rule_id: "RADAR-RT-ALLOC-OR-BLOCK".to_string(),
                        class: RadarClass::BlockingInAsyncOrRt,
                        severity: FindingSeverity::P0,
                        rel_path: rel_path.to_string(),
                        line,
                        enclosing: None,
                        snippet,
                        message: msg.to_string(),
                    });
                }
            }
            continue;
        }

        // Class 2: Aliased mutable reference dereference (`&mut *raw_ptr`) inside RT critical paths.
        if is_rt_file
            && let Some(ref_expr) = ast::RefExpr::cast(node.clone())
            && ref_expr.mut_token().is_some()
            && let Some(ast::Expr::PrefixExpr(prefix)) = ref_expr.expr()
            && prefix.op_kind() == Some(ast::UnaryOp::Deref)
        {
            let line = line_index.line_of_offset(usize::from(node.text_range().start()));
            findings.push(RadarFinding {
                rule_id: "RADAR-UNSAFE-MUT-ALIAS".to_string(),
                class: RadarClass::UnsafeAliasingOrZeroing,
                severity: FindingSeverity::P0,
                rel_path: rel_path.to_string(),
                line,
                enclosing: None,
                snippet: line_snippet(&lines, line),
                message: "potential aliased `&mut *` raw pointer dereference in real-time critical path".to_string(),
            });
            continue;
        }

        // Class 2: Raw mutable pointer cast (`as *mut T`) inside RT critical paths.
        if is_rt_file
            && let Some(cast_expr) = ast::CastExpr::cast(node.clone())
            && let Some(ast::Type::PtrType(ptr_ty)) = cast_expr.ty()
            && ptr_ty.mut_token().is_some()
        {
            let line = line_index.line_of_offset(usize::from(node.text_range().start()));
            findings.push(RadarFinding {
                rule_id: "RADAR-UNSAFE-MUT-ALIAS".to_string(),
                class: RadarClass::UnsafeAliasingOrZeroing,
                severity: FindingSeverity::P0,
                rel_path: rel_path.to_string(),
                line,
                enclosing: None,
                snippet: line_snippet(&lines, line),
                message: "raw mutable pointer cast (`as *mut`) in real-time critical path risks aliasing UB".to_string(),
            });
            continue;
        }

        // Class 5: Exact CST wildcard match arm (`_ =>`).
        if policy.check_wildcard_arms
            && let Some(match_arm) = ast::MatchArm::cast(node.clone())
            && matches!(match_arm.pat(), Some(ast::Pat::WildcardPat(_)))
        {
            let line = line_index.line_of_offset(usize::from(node.text_range().start()));
            findings.push(RadarFinding {
                rule_id: "RADAR-WILDCARD-ARM".to_string(),
                class: RadarClass::WildcardOmission,
                severity: FindingSeverity::P2,
                rel_path: rel_path.to_string(),
                line,
                enclosing: None,
                snippet: line_snippet(&lines, line),
                message: "wildcard match arm `_ =>` may silently swallow newly added enum variants"
                    .to_string(),
            });
            continue;
        }

        // Class 6B: Policy-driven CST `use` tree import-boundary checks (handles multi-line & nested groups).
        if !active_import_rules.is_empty()
            && let Some(use_item) = ast::Use::cast(node.clone())
            && let Some(use_tree) = use_item.use_tree()
        {
            let mut expanded_paths = Vec::new();
            expand_use_tree(&use_tree, "", &mut expanded_paths);
            let line = line_index.line_of_offset(usize::from(node.text_range().start()));
            let snippet = line_snippet(&lines, line);

            for rule in &active_import_rules {
                for forbidden in &rule.forbidden_prefixes {
                    if let Some(hit_path) = expanded_paths
                        .iter()
                        .find(|p| p.starts_with(forbidden.as_str()) || p.contains(forbidden.as_str()))
                    {
                        let msg = if rule.reason.trim().is_empty() {
                            format!(
                                "import `{hit_path}` matches forbidden prefix `{forbidden}`"
                            )
                        } else {
                            format!(
                                "import `{hit_path}` violates policy ({forbidden}): {}",
                                rule.reason
                            )
                        };
                        findings.push(RadarFinding {
                            rule_id: rule.rule_id.clone(),
                            class: RadarClass::ScopeOrBoundaryBreach,
                            severity: rule.severity,
                            rel_path: rel_path.to_string(),
                            line,
                            enclosing: None,
                            snippet: snippet.clone(),
                            message: msg,
                        });
                    }
                }
            }
        }
    }

    findings
}

/// Compiler-Grade Cargo DAG Boundary Verifier (`v0.7.0`, $O(|E|)$ over `Cargo.toml` metadata).
///
/// Enforces `policy.radar.cargo_boundaries` (`forbidden_crates` and `forbidden_tiers`) directly
/// against `WorkspaceDagSnapshot` (`internal_deps` + `external_deps`) — immune to `use` aliases,
/// re-exports, or `extern crate` tricks.
pub fn scan_cargo_dag_boundaries(
    dag: &WorkspaceDagSnapshot,
    policy: &WorkspacePolicy,
) -> Vec<RadarFinding> {
    if policy.radar.cargo_boundaries.is_empty() {
        return Vec::new();
    }

    let mut tier_by_crate: BTreeMap<&str, String> = BTreeMap::new();
    for node in &dag.nodes {
        let (tier, _owner) = policy.topology.classify(&node.name, &node.root_rel);
        tier_by_crate.insert(node.name.as_str(), tier);
    }

    let mut findings = Vec::new();
    for node in &dag.nodes {
        let src_tier = tier_by_crate
            .get(node.name.as_str())
            .map(String::as_str)
            .unwrap_or(policy.topology.default_tier.as_str());

        for rule in &policy.radar.cargo_boundaries {
            if !rule.from_tiers.iter().any(|t| t == src_tier) {
                continue;
            }

            for dep in node.external_deps.iter().chain(node.internal_deps.iter()) {
                let dep_underscored = dep.replace('-', "_");
                let forbidden_crate_hit = rule.forbidden_crates.iter().any(|pat| {
                    let pat_clean = pat.trim_end_matches("::");
                    glob_match(pat_clean, dep)
                        || glob_match(pat_clean, &dep_underscored)
                        || glob_match(&pat_clean.replace('_', "-"), dep)
                });

                let dep_tier = tier_by_crate.get(dep.as_str()).map(String::as_str);
                let forbidden_tier_hit = dep_tier
                    .is_some_and(|dt| rule.forbidden_tiers.iter().any(|ft| ft == dt));

                if forbidden_crate_hit || forbidden_tier_hit {
                    let reason_suffix = if rule.reason.trim().is_empty() {
                        String::new()
                    } else {
                        format!(": {}", rule.reason)
                    };
                    let prov_suffix = rule
                        .provenance
                        .as_deref()
                        .map(|p| format!(" [provenance: {p}]"))
                        .unwrap_or_default();
                    let detail = match (forbidden_crate_hit, dep_tier) {
                        (true, Some(dt)) if forbidden_tier_hit => {
                            format!(
                                "crate `{}` (tier `{src_tier}`) declares forbidden dependency `{dep}` (tier `{dt}`){reason_suffix}{prov_suffix}",
                                node.name
                            )
                        }
                        (true, _) => {
                            format!(
                                "crate `{}` (tier `{src_tier}`) declares forbidden crate dependency `{dep}`{reason_suffix}{prov_suffix}",
                                node.name
                            )
                        }
                        (false, Some(dt)) => {
                            format!(
                                "crate `{}` (tier `{src_tier}`) depends on `{dep}` in forbidden tier `{dt}`{reason_suffix}{prov_suffix}",
                                node.name
                            )
                        }
                        (false, None) => continue,
                    };

                    findings.push(RadarFinding {
                        rule_id: rule.rule_id.clone(),
                        class: RadarClass::ScopeOrBoundaryBreach,
                        severity: rule.severity,
                        rel_path: node.manifest_rel.clone(),
                        line: 1,
                        enclosing: Some(node.name.clone()),
                        snippet: format!("{} (tier={src_tier}) -> {dep}", node.name),
                        message: detail,
                    });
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

struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    fn new(src: &str) -> Self {
        let mut line_starts = vec![0usize];
        for (idx, b) in src.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self { line_starts }
    }

    fn line_of_offset(&self, offset: usize) -> u32 {
        let idx = match self.line_starts.binary_search(&offset) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        u32::try_from(idx + 1).unwrap_or(u32::MAX)
    }
}

fn line_snippet(lines: &[&str], line_1_based: u32) -> String {
    lines
        .get(line_1_based.saturating_sub(1) as usize)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn is_test_only_syntax_node(node: &SyntaxNode) -> bool {
    let Some(has_attrs) = ast::AnyHasAttrs::cast(node.clone()) else {
        return false;
    };
    has_attrs.attrs().any(|attr| {
        let compact: String = attr
            .syntax()
            .text()
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        compact.starts_with("#[test]")
            || compact.starts_with("#[tokio::test")
            || compact.starts_with("#[gpui::test")
            || compact.contains("cfg(test)")
            || compact.contains("cfg(all(test,")
            || compact.contains("cfg(any(test,")
    })
}

fn compact_path(path: &ast::Path) -> String {
    path.syntax()
        .text()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn last_path_segment(path: &ast::Path) -> String {
    path.segment()
        .and_then(|s| s.name_ref())
        .map(|n| n.text().to_string())
        .unwrap_or_else(|| compact_path(path))
}

fn expand_use_tree(tree: &ast::UseTree, prefix: &str, out: &mut Vec<String>) {
    let seg = tree.path().map(|p| compact_path(&p)).unwrap_or_default();
    let current = match (prefix.is_empty(), seg.is_empty()) {
        (true, true) => String::new(),
        (true, false) => seg,
        (false, true) => prefix.to_string(),
        (false, false) => {
            if seg == "self" {
                prefix.to_string()
            } else {
                format!("{prefix}::{seg}")
            }
        }
    };

    if let Some(list) = tree.use_tree_list() {
        for sub in list.use_trees() {
            expand_use_tree(&sub, &current, out);
        }
    } else if tree.star_token().is_some() {
        if current.is_empty() {
            out.push("*".to_string());
        } else {
            out.push(format!("{current}::*"));
        }
    } else if !current.is_empty() {
        out.push(current);
    }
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
