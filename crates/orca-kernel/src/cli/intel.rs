use std::fs;
use std::path::{Path, PathBuf};

use orca_intel::{
    StackedFactStore, WorkspaceDag, compute_thin_slice, read_inline_snippet, read_line_range,
};
use orca_types::{DEFAULT_FACTS_DB_PATH, OrcaError, OrcaResult, resolve_main_repo_root};

use orca_kernel::mcp::parse_range_query;

fn resolve_facts_db_path(repo: &Path, db: &Path) -> PathBuf {
    if db == Path::new(DEFAULT_FACTS_DB_PATH) {
        resolve_main_repo_root(repo).join(db)
    } else {
        db.to_path_buf()
    }
}

pub fn handle_dag(repo: &Path) -> OrcaResult<()> {
    let dag = WorkspaceDag::load_from_cargo_metadata(repo)?;
    println!("{}", serde_json::to_string_pretty(&dag)?);
    Ok(())
}

pub fn handle_index(repo: &Path, db: &Path) -> OrcaResult<()> {
    let resolved_db = resolve_facts_db_path(repo, db);
    let store = StackedFactStore::open_base(repo, &resolved_db)?;
    let stats = store.index_workspace()?;
    println!("{}", serde_json::to_string_pretty(&stats)?);
    Ok(())
}

pub fn handle_lens(
    repo: &Path,
    db: &Path,
    mode: &str,
    query: &str,
    inline: u32,
    depth: u32,
    max_lines: usize,
) -> OrcaResult<()> {
    let resolved_db = resolve_facts_db_path(repo, db);
    let output = match mode {
        "range" => {
            let (rel_path, start, end) = parse_range_query(query)?;
            let (eff_start, eff_end, total_file_lines, truncated, content) =
                read_line_range(repo, &rel_path, start, end, max_lines)?;
            serde_json::json!({
                "mode": "range",
                "rel_path": rel_path,
                "start_line": eff_start,
                "end_line": eff_end,
                "total_file_lines": total_file_lines,
                "truncated": truncated,
                "content": content,
            })
        }
        "body" => {
            let store = StackedFactStore::open_base(repo, &resolved_db)?;
            let nodes = store.lookup_symbol(query, 5)?;
            if nodes.is_empty() {
                let suggestions = store.suggest_similar_symbols(query, 8)?;
                serde_json::json!({
                    "mode": "body",
                    "query": query,
                    "found": false,
                    "matches": [],
                    "suggestions": suggestions,
                })
            } else {
                let mut matches = Vec::with_capacity(nodes.len());
                for n in nodes {
                    let (eff_start, eff_end, total_file_lines, truncated, body) =
                        read_line_range(repo, &n.rel_path, n.start_line, n.end_line, max_lines)?;
                    matches.push(serde_json::json!({
                        "symbol": n,
                        "start_line": eff_start,
                        "end_line": eff_end,
                        "total_file_lines": total_file_lines,
                        "truncated": truncated,
                        "body": body,
                    }));
                }
                serde_json::json!({
                    "mode": "body",
                    "query": query,
                    "found": true,
                    "matches": matches,
                })
            }
        }
        "symbol" => {
            let store = StackedFactStore::open_base(repo, &resolved_db)?;
            let nodes = store.lookup_symbol(query, 10)?;
            let enriched: Vec<_> = nodes
                .into_iter()
                .map(|n| {
                    let snippet = read_inline_snippet(repo, &n.rel_path, n.start_line, inline);
                    serde_json::json!({
                        "symbol": n,
                        "inline_snippet": snippet,
                    })
                })
                .collect();
            let suggestions = if enriched.is_empty() {
                store.suggest_similar_symbols(query, 8)?
            } else {
                Vec::new()
            };
            serde_json::json!({
                "mode": "symbol",
                "matches": enriched,
                "suggestions": suggestions,
            })
        }
        "callers" => {
            let store = StackedFactStore::open_base(repo, &resolved_db)?;
            let hits = store.find_callers_inline(query, inline, 25)?;
            serde_json::json!({ "mode": "callers", "hits": hits })
        }
        "skeleton" => {
            let store = StackedFactStore::open_base(repo, &resolved_db)?;
            let lines = store.hierarchical_skeleton(query)?;
            serde_json::json!({ "mode": "skeleton", "path": query, "skeleton": lines })
        }
        "thin_slice" => {
            let store = StackedFactStore::open_base(repo, &resolved_db)?;
            match store.lookup_symbol(query, 1)?.into_iter().next() {
                Some(target) => {
                    let src = fs::read_to_string(repo.join(&target.rel_path))?;
                    let slice = compute_thin_slice(&src, &target, depth);
                    serde_json::json!({
                        "mode": "thin_slice",
                        "found": true,
                        "slice": slice,
                    })
                }
                None => {
                    let suggestions = store.suggest_similar_symbols(query, 8)?;
                    serde_json::json!({
                        "mode": "thin_slice",
                        "query": query,
                        "found": false,
                        "slice": null,
                        "suggestions": suggestions,
                    })
                }
            }
        }
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported lens mode '{other}': expected symbol|callers|skeleton|thin_slice|body|range"
            )));
        }
    };
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}
