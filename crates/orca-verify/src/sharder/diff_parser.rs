use std::path::Path;
use std::process::Command;

use orca_types::{AuditFileDiff, OrcaError, OrcaResult, TopologyPolicy};

/// Parses a real `git diff -U3 --no-color <base_ref>..<head_ref>` classifying tiers via `TopologyPolicy`.
pub fn parse_git_diff_u3(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    topology: &TopologyPolicy,
) -> OrcaResult<Vec<AuditFileDiff>> {
    let range = format!("{base_ref}..{head_ref}");
    let out = Command::new("git")
        .args(["diff", "-U3", "--no-color", &range])
        .current_dir(repo_root)
        .output()
        .map_err(|e| OrcaError::Io(format!("failed to invoke git diff: {e}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(OrcaError::Verification(format!(
            "git diff -U3 {range} failed: {stderr}"
        )));
    }

    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_unified_diff_text(&text, topology))
}

/// Parses raw unified diff (`-U3`) text into structured `AuditFileDiff` entries classified by `TopologyPolicy`.
pub fn parse_unified_diff_text(diff_text: &str, topology: &TopologyPolicy) -> Vec<AuditFileDiff> {
    let mut files = Vec::new();
    let mut current_path: Option<String> = None;
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut hunks: Vec<String> = Vec::new();
    let mut current_hunk: Vec<String> = Vec::new();

    let flush_hunk = |hunks: &mut Vec<String>, current_hunk: &mut Vec<String>| {
        if !current_hunk.is_empty() {
            hunks.push(current_hunk.join("\n"));
            current_hunk.clear();
        }
    };

    let flush_file = |files: &mut Vec<AuditFileDiff>,
                      current_path: &mut Option<String>,
                      added: &mut usize,
                      removed: &mut usize,
                      hunks: &mut Vec<String>| {
        if let Some(rel) = current_path.take() {
            let crate_name = infer_crate_from_rel(&rel);
            let (tier_tag, _owner) = topology.classify(&crate_name, &rel);
            files.push(AuditFileDiff {
                rel_path: rel,
                crate_name,
                tier_tag,
                added_lines: *added,
                removed_lines: *removed,
                hunks_u3: std::mem::take(hunks),
            });
            *added = 0;
            *removed = 0;
        }
    };

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_hunk(&mut hunks, &mut current_hunk);
            flush_file(
                &mut files,
                &mut current_path,
                &mut added,
                &mut removed,
                &mut hunks,
            );
            let b_path = rest
                .split(" b/")
                .nth(1)
                .map(str::to_string)
                .unwrap_or_else(|| rest.to_string());
            current_path = Some(b_path);
        } else if line.starts_with("@@ ") {
            flush_hunk(&mut hunks, &mut current_hunk);
            current_hunk.push(line.to_string());
        } else if !current_hunk.is_empty() {
            if line.starts_with('+') && !line.starts_with("+++") {
                added += 1;
            } else if line.starts_with('-') && !line.starts_with("---") {
                removed += 1;
            }
            current_hunk.push(line.to_string());
        }
    }

    flush_hunk(&mut hunks, &mut current_hunk);
    flush_file(
        &mut files,
        &mut current_path,
        &mut added,
        &mut removed,
        &mut hunks,
    );
    files
}

pub(super) fn count_hunk_changed_lines(hunk: &str) -> usize {
    hunk.lines()
        .filter(|l| {
            (l.starts_with('+') && !l.starts_with("+++"))
                || (l.starts_with('-') && !l.starts_with("---"))
        })
        .count()
}

fn infer_crate_from_rel(rel_path: &str) -> String {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() >= 2 && parts[0] == "crates" {
        return parts[1].to_string();
    }
    "root".to_string()
}
