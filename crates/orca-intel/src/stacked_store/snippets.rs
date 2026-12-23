use std::fs;
use std::path::Path;

use orca_types::{OrcaError, OrcaResult};

/// Reads `±context_lines` around 1-indexed `center_line` from `root/rel_path`.
pub fn read_inline_snippet(
    root: &Path,
    rel_path: &str,
    center_line: u32,
    context_lines: u32,
) -> String {
    let Ok(content) = fs::read_to_string(root.join(rel_path)) else {
        return String::new();
    };
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let center_idx = center_line.saturating_sub(1) as usize;
    let start = center_idx.saturating_sub(context_lines as usize);
    let end = (center_idx + context_lines as usize + 1).min(lines.len());
    lines[start..end]
        .iter()
        .enumerate()
        .map(|(offset, text)| {
            let line_no = start + offset + 1;
            let marker = if line_no == center_line as usize {
                ">"
            } else {
                " "
            };
            format!("{marker}{line_no:>5} | {text}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Reads an exact 1-indexed inclusive line range `[start_line..=end_line]` from `root/rel_path`,
/// capped at `max_lines` and rejecting path traversal (`normalize_rel_path`).
pub fn read_line_range(
    root: &Path,
    rel_path: &str,
    start_line: u32,
    end_line: u32,
    max_lines: usize,
) -> OrcaResult<(u32, u32, usize, bool, String)> {
    let norm = orca_types::normalize_rel_path(rel_path)?;
    let full = root.join(&norm);
    if !full.is_file() {
        return Err(OrcaError::NotFound(format!(
            "source file does not exist: {norm}"
        )));
    }
    let content = fs::read_to_string(&full)?;
    let lines: Vec<&str> = content.lines().collect();
    let total_file_lines = lines.len();
    if total_file_lines == 0 {
        return Ok((1, 0, 0, false, String::new()));
    }
    let s = start_line.max(1) as usize;
    let requested_end = end_line.max(start_line.max(1)) as usize;
    let cap = max_lines.max(1);
    let bounded_end = requested_end.min(total_file_lines);
    let effective_end = bounded_end.min(s.saturating_add(cap).saturating_sub(1));
    let truncated = bounded_end > effective_end;

    if s > total_file_lines {
        return Err(OrcaError::Validation(format!(
            "start_line {s} exceeds file length ({total_file_lines} lines) for {norm}"
        )));
    }

    let formatted = lines[(s - 1)..effective_end]
        .iter()
        .enumerate()
        .map(|(offset, text)| {
            let line_no = s + offset;
            format!("{line_no:>5} | {text}")
        })
        .collect::<Vec<_>>()
        .join("\n");

    Ok((
        u32::try_from(s).unwrap_or(u32::MAX),
        u32::try_from(effective_end).unwrap_or(u32::MAX),
        total_file_lines,
        truncated,
        formatted,
    ))
}
