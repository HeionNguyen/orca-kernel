use std::collections::{BTreeMap, BTreeSet};

use orca_types::{SliceLine, SymbolNode, ThinSliceResult};
use ra_ap_syntax::{AstNode, Edition, SourceFile, ast};

/// Hierarchical Thin Slicer (`S-Glean` — Sridharan, Fink, Bodík, PLDI 2007).
///
/// Extracts only direct value-producing statements (signature, return/tail seeds, direct
/// def-use producers up to `depth`) rather than full control-dependence slices, shrinking
/// context by 3×–9× while allowing progressive `expand_slice(depth + 1)` on demand.
pub fn compute_thin_slice(source: &str, node: &SymbolNode, depth: u32) -> ThinSliceResult {
    let all_lines: Vec<&str> = source.lines().collect();
    let start_idx = node.start_line.saturating_sub(1) as usize;
    let end_idx = (node.end_line as usize).min(all_lines.len());
    if start_idx >= end_idx {
        return ThinSliceResult {
            symbol_id: node.symbol_id.clone(),
            qualified_name: node.qualified_name.clone(),
            rel_path: node.rel_path.clone(),
            start_line: node.start_line,
            end_line: node.end_line,
            depth,
            total_body_lines: 0,
            slice_lines: Vec::new(),
            referenced_callees: Vec::new(),
        };
    }

    let body_slice = &all_lines[start_idx..end_idx];
    let total_body_lines = u32::try_from(body_slice.len()).unwrap_or(0);
    let snippet_text = body_slice.join("\n");

    // Extract referenced callees cleanly via ra_ap_syntax.
    let referenced_callees = extract_callees_from_snippet(&snippet_text);

    // If function is already tiny (<= 14 lines), return it in full with line numbers.
    if body_slice.len() <= 14 {
        let slice_lines = body_slice
            .iter()
            .enumerate()
            .map(|(i, text)| SliceLine {
                line_no: node.start_line + u32::try_from(i).unwrap_or(0),
                text: (*text).to_string(),
                reason: if i == 0 {
                    "signature".to_string()
                } else {
                    "compact_body".to_string()
                },
            })
            .collect();
        return ThinSliceResult {
            symbol_id: node.symbol_id.clone(),
            qualified_name: node.qualified_name.clone(),
            rel_path: node.rel_path.clone(),
            start_line: node.start_line,
            end_line: node.end_line,
            depth,
            total_body_lines,
            slice_lines,
            referenced_callees,
        };
    }

    let mut selected: BTreeMap<usize, String> = BTreeMap::new();
    let mut tracked_vars: BTreeSet<String> = BTreeSet::new();

    // 1. Always include signature header lines up to opening `{`.
    for (i, line) in body_slice.iter().enumerate() {
        selected.insert(i, "signature".to_string());
        if line.contains('{') {
            break;
        }
    }

    // 2. Identify seed lines: explicit `return`, `?` propagation, state mutations (`self.`),
    //    and the final non-closing-brace tail expression.
    for (i, line) in body_slice.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("return ")
            || trimmed == "return;"
            || trimmed.starts_with("Ok(")
            || trimmed.starts_with("Err(")
            || trimmed.contains("self.")
            || trimmed.contains("?;")
        {
            selected
                .entry(i)
                .or_insert_with(|| "return_or_state_seed".to_string());
            collect_identifiers(trimmed, &mut tracked_vars);
        }
    }
    // Include the last meaningful expression line before final `}`.
    for i in (0..body_slice.len()).rev() {
        let trimmed = body_slice[i].trim();
        if !trimmed.is_empty() && trimmed != "}" && !trimmed.starts_with("//") {
            selected.entry(i).or_insert_with(|| "tail_seed".to_string());
            collect_identifiers(trimmed, &mut tracked_vars);
            break;
        }
    }

    // 3. Direct producer def-use expansion for `depth` hops (`depth == 1` = classic Thin Slice).
    let hops = depth.clamp(1, 4);
    for hop in 1..=hops {
        let mut newly_tracked = BTreeSet::new();
        for (i, line) in body_slice.iter().enumerate() {
            if selected.contains_key(&i) {
                continue;
            }
            let trimmed = line.trim();
            if let Some(lhs_vars) = extract_defined_vars(trimmed)
                && lhs_vars.iter().any(|v| tracked_vars.contains(v))
            {
                selected.insert(i, format!("producer_d{hop}"));
                collect_identifiers(trimmed, &mut newly_tracked);
            }
        }
        tracked_vars.extend(newly_tracked);
    }

    let slice_lines = selected
        .into_iter()
        .filter_map(|(rel_idx, reason)| {
            body_slice.get(rel_idx).map(|text| SliceLine {
                line_no: node.start_line + u32::try_from(rel_idx).unwrap_or(0),
                text: (*text).to_string(),
                reason,
            })
        })
        .collect();

    ThinSliceResult {
        symbol_id: node.symbol_id.clone(),
        qualified_name: node.qualified_name.clone(),
        rel_path: node.rel_path.clone(),
        start_line: node.start_line,
        end_line: node.end_line,
        depth: hops,
        total_body_lines,
        slice_lines,
        referenced_callees,
    }
}

fn extract_callees_from_snippet(snippet: &str) -> Vec<String> {
    let parsed = SourceFile::parse(snippet, Edition::Edition2024);
    let mut callees = BTreeSet::new();
    for n in parsed.syntax_node().descendants() {
        if let Some(mc) = ast::MethodCallExpr::cast(n.clone())
            && let Some(nr) = mc.name_ref()
        {
            callees.insert(nr.text().to_string());
        } else if let Some(c) = ast::CallExpr::cast(n)
            && let Some(e) = c.expr()
        {
            let txt = e.syntax().text().to_string();
            let last = txt.rsplit("::").next().unwrap_or(&txt).trim();
            if is_ident(last) {
                callees.insert(last.to_string());
            }
        }
    }
    callees.into_iter().collect()
}

fn extract_defined_vars(line: &str) -> Option<Vec<String>> {
    // Matches `let [mut] x [: T] = ...` or `let (a, b) = ...` or `x = ...` / `x.push(...)`.
    if let Some(after_let) = line.strip_prefix("let ") {
        let lhs = after_let.split('=').next()?;
        let mut vars = Vec::new();
        collect_identifiers(lhs, &mut vars_to_set(&mut vars));
        if !vars.is_empty() {
            return Some(vars);
        }
    }
    if let Some((lhs, _rhs)) = line.split_once(" = ") {
        let clean = lhs.trim().trim_start_matches('*');
        if is_ident(clean) {
            return Some(vec![clean.to_string()]);
        }
    }
    None
}

fn vars_to_set(target: &mut Vec<String>) -> VarCollector<'_> {
    VarCollector(target)
}

struct VarCollector<'a>(&'a mut Vec<String>);

trait IdentSink {
    fn push_ident(&mut self, ident: String);
}

impl IdentSink for BTreeSet<String> {
    fn push_ident(&mut self, ident: String) {
        self.insert(ident);
    }
}

impl IdentSink for VarCollector<'_> {
    fn push_ident(&mut self, ident: String) {
        if !self.0.contains(&ident) {
            self.0.push(ident);
        }
    }
}

fn collect_identifiers(line: &str, sink: &mut impl IdentSink) {
    const KEYWORDS: &[&str] = &[
        "let", "mut", "pub", "fn", "if", "else", "match", "return", "for", "in", "while", "loop",
        "async", "await", "Ok", "Err", "Some", "None", "self", "Self", "true", "false", "ref",
        "as", "use", "const", "struct", "enum",
    ];
    let mut current = String::new();
    for ch in line.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch);
        } else {
            if !current.is_empty()
                && current.len() >= 2
                && !KEYWORDS.contains(&current.as_str())
                && !current.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                sink.push_ident(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if !current.is_empty()
        && current.len() >= 2
        && !KEYWORDS.contains(&current.as_str())
        && !current.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        sink.push_ident(current);
    }
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
