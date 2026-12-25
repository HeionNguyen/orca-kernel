use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use orca_types::{
    CargoWorkspaceLintFacts, DEFAULT_REPO_POLICY_TOML, EntrypointFact, GitRemoteFact, OrcaResult,
    RustWorkspaceFacts, SpecDocumentFact, WorkspaceDagSnapshot, resolve_git_common_dir, sha256_str,
};

use crate::dag::WorkspaceDag;

/// Maximum number of Markdown headings extracted per normative document into `policy-facts.json`.
const MAX_DOC_HEADINGS: usize = 25;

/// Computes a deterministic SHA-256 fingerprint of a Cargo workspace's member topology.
pub fn compute_workspace_members_sha256(dag: &WorkspaceDagSnapshot) -> String {
    let mut lines: Vec<String> = dag
        .nodes
        .iter()
        .map(|n| format!("{}|{}|{}", n.name, n.manifest_rel, n.root_rel))
        .collect();
    lines.sort();
    sha256_str(&lines.join("\n"))
}

/// Deterministically extracts Ground-Truth Compiler & Workspace Facts ($\mathcal{R}$, 0 LLM)
/// from a Rust repository: `cargo metadata` DAG, `[workspace.lints]`, binary entrypoints,
/// critical `rt/` directories, normative docs/gate scripts/CI workflows, and Git remotes.
pub fn extract_rust_workspace_facts(repo: &Path) -> OrcaResult<RustWorkspaceFacts> {
    let dag = WorkspaceDag::load_from_cargo_metadata(repo)?;
    let workspace_members_sha256 = compute_workspace_members_sha256(&dag);

    let root_manifest_path = repo.join("Cargo.toml");
    let (cargo_toml_sha256, edition, repository_url, workspace_lints) =
        if root_manifest_path.is_file() {
            let raw = fs::read_to_string(&root_manifest_path)?;
            let hash = Some(sha256_str(&raw));
            let (ed, rep, lints) = parse_root_cargo_manifest(&raw);
            (hash, ed, rep, lints)
        } else {
            (None, None, None, CargoWorkspaceLintFacts::default())
        };

    let project_name = repo
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty() && s != "." && s != "..")
        .or_else(|| dag.nodes.first().map(|n| n.name.clone()))
        .unwrap_or_else(|| "workspace".to_string());

    // Measure binary entrypoints (`src/main.rs`) across workspace members.
    let mut entrypoints = Vec::new();
    let mut critical_paths = BTreeSet::new();
    for node in &dag.nodes {
        let base_dir = if node.root_rel == "." {
            repo.to_path_buf()
        } else {
            repo.join(&node.root_rel)
        };

        let main_rs = base_dir.join("src/main.rs");
        if main_rs.is_file() {
            let rel_path = if node.root_rel == "." {
                "src/main.rs".to_string()
            } else {
                format!("{}/src/main.rs", node.root_rel)
            };
            let line_count = fs::read_to_string(&main_rs)
                .map(|s| s.lines().count())
                .unwrap_or(0);
            entrypoints.push(EntrypointFact {
                crate_name: node.name.clone(),
                rel_path,
                line_count,
            });
        }

        let rt_dir = base_dir.join("src/rt");
        if rt_dir.is_dir() {
            let rel_rt = if node.root_rel == "." {
                "src/rt/**".to_string()
            } else {
                format!("{}/src/rt/**", node.root_rel)
            };
            critical_paths.insert(rel_rt);
        }
    }
    entrypoints.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let normative_docs = discover_normative_sources(repo);
    let git_remotes = discover_git_remotes(repo);
    let git_excluded_orca = check_git_excluded_orca(repo);

    Ok(RustWorkspaceFacts {
        workspace_root: dag.workspace_root.clone(),
        project_name,
        edition,
        repository_url,
        dag,
        workspace_members_sha256,
        cargo_toml_sha256,
        workspace_lints,
        entrypoints,
        critical_paths_detected: critical_paths.into_iter().collect(),
        normative_docs,
        git_remotes,
        git_excluded_orca,
    })
}

fn parse_root_cargo_manifest(
    raw_toml: &str,
) -> (Option<String>, Option<String>, CargoWorkspaceLintFacts) {
    let Ok(val) = toml::from_str::<toml::Value>(raw_toml) else {
        return (None, None, CargoWorkspaceLintFacts::default());
    };

    let ws_pkg = val.get("workspace").and_then(|w| w.get("package"));
    let root_pkg = val.get("package");

    let edition = ws_pkg
        .and_then(|p| p.get("edition"))
        .or_else(|| root_pkg.and_then(|p| p.get("edition")))
        .and_then(toml::Value::as_str)
        .map(str::to_string);

    let repository_url = ws_pkg
        .and_then(|p| p.get("repository"))
        .or_else(|| root_pkg.and_then(|p| p.get("repository")))
        .and_then(toml::Value::as_str)
        .map(str::to_string);

    let mut lints = CargoWorkspaceLintFacts::default();
    let ws_lints = val.get("workspace").and_then(|w| w.get("lints"));
    let root_lints = val.get("lints");
    let lints_table = ws_lints.or(root_lints);

    if let Some(lt) = lints_table {
        if let Some(rust_tbl) = lt.get("rust").and_then(toml::Value::as_table)
            && is_lint_denied(rust_tbl.get("unsafe_op_in_unsafe_fn"))
        {
            lints.deny_unsafe_op_in_unsafe_fn = true;
        }
        if let Some(clippy_tbl) = lt.get("clippy").and_then(toml::Value::as_table) {
            for (k, v) in clippy_tbl {
                if is_lint_denied(Some(v)) {
                    lints.raw_clippy_denies.push(k.clone());
                    match k.as_str() {
                        "unwrap_used" => lints.deny_unwrap_used = true,
                        "expect_used" => lints.deny_expect_used = true,
                        "panic" => lints.deny_panic = true,
                        "todo" => lints.deny_todo = true,
                        "unimplemented" => lints.deny_unimplemented = true,
                        "dbg_macro" => lints.deny_dbg_macro = true,
                        _ => {}
                    }
                }
            }
            lints.raw_clippy_denies.sort();
        }
    }

    (edition, repository_url, lints)
}

fn is_lint_denied(v: Option<&toml::Value>) -> bool {
    let Some(val) = v else {
        return false;
    };
    if let Some(s) = val.as_str() {
        return matches!(s, "deny" | "forbid");
    }
    if let Some(tbl) = val.as_table()
        && let Some(level) = tbl.get("level").and_then(toml::Value::as_str)
    {
        return matches!(level, "deny" | "forbid");
    }
    false
}

fn discover_normative_sources(repo: &Path) -> Vec<SpecDocumentFact> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    // Primary constitutional normative docs (small, high-signal, always inspected first).
    for top_doc in ["AGENTS.md", "CLAUDE.md", "ARCHITECTURE.md"] {
        let p = repo.join(top_doc);
        if p.is_file()
            && seen.insert(top_doc.to_string())
            && let Some(fact) = read_spec_fact(top_doc, &p, "primary_normative")
        {
            found.push(fact);
        }
    }

    // Secondary reference docs (`README.md` + `docs/*.md`): inspect targeted sections via `L<n>:` headings + `lens(mode="range")`.
    let readme = repo.join("README.md");
    if readme.is_file()
        && seen.insert("README.md".to_string())
        && let Some(fact) = read_spec_fact("README.md", &readme, "reference_doc")
    {
        found.push(fact);
    }

    let docs_dir = repo.join("docs");
    if docs_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&docs_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|e| e == "md") {
                let rel = format!("docs/{}", entry.file_name().to_string_lossy());
                if seen.insert(rel.clone())
                    && let Some(fact) = read_spec_fact(&rel, &path, "reference_doc")
                {
                    found.push(fact);
                }
            }
        }
    }

    // `scripts/*.sh` gate scripts.
    let scripts_dir = repo.join("scripts");
    if scripts_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&scripts_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|e| e == "sh") {
                let rel = format!("scripts/{}", entry.file_name().to_string_lossy());
                if seen.insert(rel.clone())
                    && let Some(fact) = read_spec_fact(&rel, &path, "gate_script")
                {
                    found.push(fact);
                }
            }
        }
    }

    // `.github/workflows/*.{yml,yaml}` CI definitions.
    let wf_dir = repo.join(".github/workflows");
    if wf_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&wf_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_yaml = path
                .extension()
                .is_some_and(|e| e == "yml" || e == "yaml");
            if path.is_file() && is_yaml {
                let rel = format!(".github/workflows/{}", entry.file_name().to_string_lossy());
                if seen.insert(rel.clone())
                    && let Some(fact) = read_spec_fact(&rel, &path, "ci_workflow")
                {
                    found.push(fact);
                }
            }
        }
    }

    found.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    found
}

fn read_spec_fact(rel_path: &str, abs_path: &Path, kind: &str) -> Option<SpecDocumentFact> {
    let raw = fs::read_to_string(abs_path).ok()?;
    let headings = if matches!(kind, "primary_normative" | "reference_doc") {
        extract_markdown_headings(&raw, MAX_DOC_HEADINGS)
    } else {
        Vec::new()
    };
    Some(SpecDocumentFact {
        rel_path: rel_path.to_string(),
        sha256: sha256_str(&raw),
        line_count: raw.lines().count(),
        kind: kind.to_string(),
        headings,
    })
}

fn extract_markdown_headings(markdown: &str, max_headings: usize) -> Vec<String> {
    let mut headings = Vec::new();
    let mut in_code_fence = false;
    for (idx, line) in markdown.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence {
            continue;
        }
        let is_h1_to_h3 = trimmed.starts_with("# ")
            || trimmed.starts_with("## ")
            || trimmed.starts_with("### ");
        if is_h1_to_h3 {
            headings.push(format!("L{}: {trimmed}", idx + 1));
            if headings.len() >= max_headings {
                break;
            }
        }
    }
    headings
}

fn check_git_excluded_orca(repo: &Path) -> bool {
    if resolve_git_common_dir(repo).is_none() {
        return false;
    }
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["check-ignore", "-q", "--no-index", DEFAULT_REPO_POLICY_TOML])
        .status()
        .is_ok_and(|s| s.success())
}

fn discover_git_remotes(repo: &Path) -> Vec<GitRemoteFact> {
    let Ok(out) = Command::new("git")
        .args(["remote", "-v"])
        .current_dir(repo)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut seen = BTreeSet::new();
    let mut remotes = Vec::new();

    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(url) = parts.next() else {
            continue;
        };
        if !seen.insert(name.to_string()) {
            continue;
        }
        let default_branch = Command::new("git")
            .args([
                "symbolic-ref",
                "--short",
                &format!("refs/remotes/{name}/HEAD"),
            ])
            .current_dir(repo)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                s.strip_prefix(&format!("{name}/"))
                    .unwrap_or(&s)
                    .to_string()
            });

        remotes.push(GitRemoteFact {
            remote_name: name.to_string(),
            url: url.to_string(),
            default_branch,
        });
    }
    remotes.sort_by(|a, b| a.remote_name.cmp(&b.remote_name));
    remotes
}
