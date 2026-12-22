use std::path::Path;
use std::process::Command;

use orca_types::{
    DeliveryEvidence, DeliveryPolicy, MergeStrategy, OrcaError, OrcaResult, glob_match,
    sha256_parts,
};

/// Computes the deterministic branch name for `run_id` and strictly rejects protected branches.
pub fn render_delivery_branch_name(policy: &DeliveryPolicy, run_id: &str) -> OrcaResult<String> {
    let sanitized: String = run_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if sanitized.is_empty() {
        return Err(OrcaError::Validation(
            "run_id produced empty delivery branch name".to_string(),
        ));
    }
    let branch = policy.branch_template.replace("{run_id}", &sanitized);
    assert_not_protected_branch(&branch, &policy.protected_branches)?;
    Ok(branch)
}

/// Strictly forbids writing or pushing directly to any branch matching `protected_branches`.
pub fn assert_not_protected_branch(branch: &str, protected_branches: &[String]) -> OrcaResult<()> {
    let trimmed = branch.trim();
    if trimmed.is_empty() {
        return Err(OrcaError::Validation(
            "delivery target branch cannot be empty".to_string(),
        ));
    }
    for pat in protected_branches {
        if glob_match(pat, trimmed) {
            return Err(OrcaError::CapabilityViolation(format!(
                "refusing direct delivery to protected branch '{trimmed}' (matched policy pattern '{pat}')"
            )));
        }
    }
    Ok(())
}

/// Computes the canonical cryptographic `action_hash` bound to Human Gate approvals for `deliver publish`.
pub fn compute_delivery_action_hash(
    run_id: &str,
    branch_name: &str,
    commit_sha: &str,
    contract_hash: &str,
) -> String {
    sha256_parts(&[
        b"deliver_publish",
        run_id.as_bytes(),
        branch_name.as_bytes(),
        commit_sha.as_bytes(),
        contract_hash.as_bytes(),
    ])
}

/// Renders a clean Conventional Commit message carrying tamper-evident Cryptographic Git Trailers.
pub fn render_provenance_commit_message(evidence: &DeliveryEvidence) -> String {
    let mut out = String::new();
    let title = if evidence.title.trim().is_empty() {
        format!("feat({}): verified delivery", evidence.run_id)
    } else if evidence.title.contains(':') {
        evidence.title.trim().to_string()
    } else {
        format!("feat({}): {}", evidence.run_id, evidence.title.trim())
    };
    out.push_str(&title);
    out.push_str("\n\n");
    if !evidence.summary.trim().is_empty() {
        out.push_str(evidence.summary.trim());
        out.push_str("\n\n");
    }
    out.push_str(&format!("Orca-Run-Id: {}\n", evidence.run_id));
    if !evidence.policy_hash.trim().is_empty() {
        out.push_str(&format!("Orca-Policy-Hash: {}\n", evidence.policy_hash.trim()));
    }
    out.push_str(&format!(
        "Orca-Contract-Hash: {}\n",
        evidence.contract_hash.trim()
    ));
    out.push_str(&format!(
        "Orca-InToto-Chain: {}\n",
        evidence.in_toto_chain_hash.trim()
    ));
    out.push_str(&format!(
        "Orca-Audit-Verdict: {} (p0={}, p1={})\n",
        evidence.audit_verdict.trim(),
        evidence.p0_count,
        evidence.p1_count
    ));
    out
}

/// Renders a concise, transparent, audit-grade PR Verification Dossier in Markdown.
pub fn render_verification_dossier(evidence: &DeliveryEvidence, branch: &str, base: &str) -> String {
    let mut md = String::new();
    md.push_str("## Orca Verification Dossier\n\n");
    if !evidence.summary.trim().is_empty() {
        md.push_str(evidence.summary.trim());
        md.push_str("\n\n");
    }
    md.push_str("| Dimension | Verified Value |\n| :--- | :--- |\n");
    md.push_str(&format!("| **Run ID** | `{}` |\n", evidence.run_id));
    md.push_str(&format!("| **Branch -> Base** | `{branch}` -> `{base}` |\n"));
    md.push_str(&format!(
        "| **Audit Verdict** | `{}` (`P0 = {}`, `P1 = {}`) |\n",
        evidence.audit_verdict, evidence.p0_count, evidence.p1_count
    ));
    md.push_str(&format!("| **Contract Hash** | `{}` |\n", evidence.contract_hash));
    md.push_str(&format!(
        "| **in-toto Chain Hash** | `{}` |\n",
        evidence.in_toto_chain_hash
    ));
    if !evidence.policy_hash.trim().is_empty() {
        md.push_str(&format!("| **Policy Lock Hash** | `{}` |\n", evidence.policy_hash));
    }
    if !evidence.touched_crates.is_empty() {
        md.push_str(&format!(
            "| **Touched Crates** | {} |\n",
            evidence
                .touched_crates
                .iter()
                .map(|c| format!("`{c}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !evidence.convergence_trace.is_empty() {
        md.push_str(&format!(
            "| **Convergence Trace** | {} |\n",
            evidence.convergence_trace.join(" -> ")
        ));
    }
    if let Some(otel) = &evidence.otel_summary
        && !otel.trim().is_empty()
    {
        md.push_str(&format!("| **OTel Scorecard** | {} |\n", otel.trim()));
    }
    md
}

/// Prepares an isolated local delivery branch (creating or checking it out from `base_branch` if new),
/// stages changes, creates a Conventional Commit with Crypto Trailers (idempotent if tree is clean),
/// and returns the resulting HEAD commit SHA.
pub fn prepare_local_delivery_branch(
    repo: &Path,
    branch: &str,
    base_branch: &str,
    protected_branches: &[String],
    commit_msg: &str,
) -> OrcaResult<String> {
    assert_not_protected_branch(branch, protected_branches)?;

    // Check if branch already exists locally.
    let branch_exists = run_git_status_ok(repo, &["show-ref", "--verify", &format!("refs/heads/{branch}")]);
    if branch_exists {
        run_git(repo, &["checkout", branch])?;
    } else if run_git_status_ok(repo, &["show-ref", "--verify", &format!("refs/heads/{base_branch}")]) {
        run_git(repo, &["checkout", "-b", branch, base_branch])?;
    } else {
        // Fallback: branch from current HEAD (supports freshly initialized or stacked repos).
        run_git(repo, &["checkout", "-b", branch])?;
    }

    run_git(repo, &["add", "-A"])?;
    let status = run_git(repo, &["status", "--porcelain"])?;
    if !status.trim().is_empty() {
        run_git(repo, &["commit", "-m", commit_msg])?;
    }

    let sha = run_git(repo, &["rev-parse", "HEAD"])?;
    Ok(sha.trim().to_string())
}

/// Pushes an isolated non-protected branch to `remote` without `--force`.
pub fn push_delivery_branch(
    repo: &Path,
    remote: &str,
    branch: &str,
    protected_branches: &[String],
) -> OrcaResult<()> {
    assert_not_protected_branch(branch, protected_branches)?;
    run_git(repo, &["push", "-u", remote, branch])?;
    Ok(())
}

/// Idempotent GitHub PR upsert via `gh` CLI (configurable via `ORCA_GH_BIN` for offline mock tests).
///
/// Checks `gh pr list --head <branch> --json number,url` first:
/// - Existing PR -> `gh pr edit` (never creates duplicate PRs on saga retry!)
/// - Missing PR -> `gh pr create`
pub fn sync_github_pr(
    repo: &Path,
    branch: &str,
    base_branch: &str,
    title: &str,
    body: &str,
    draft: bool,
) -> OrcaResult<(Option<u64>, String)> {
    let gh = std::env::var("ORCA_GH_BIN").unwrap_or_else(|_| "gh".to_string());

    let list_out = run_cmd(
        repo,
        &gh,
        &["pr", "list", "--head", branch, "--json", "number,url"],
    )?;
    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&list_out)
        && let Some(first) = arr.first()
        && let Some(num) = first["number"].as_u64()
    {
        let num_s = num.to_string();
        run_cmd(
            repo,
            &gh,
            &["pr", "edit", &num_s, "--title", title, "--body", body],
        )?;
        let url = first["url"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_string();
        return Ok((Some(num), url));
    }

    let mut args = vec![
        "pr",
        "create",
        "--base",
        base_branch,
        "--head",
        branch,
        "--title",
        title,
        "--body",
        body,
    ];
    if draft {
        args.push("--draft");
    }
    let created = run_cmd(repo, &gh, &args)?;
    let url = created
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();

    // Parse trailing PR number from URL if present (e.g. `.../pull/42`).
    let num = url
        .rsplit('/')
        .next()
        .and_then(|seg| seg.parse::<u64>().ok());
    Ok((num, url))
}

/// Checks GitHub PR CI status via `gh pr checks <pr_ref>` (`External Asynchronous Oracle`).
pub fn check_github_pr_ci(repo: &Path, pr_ref: &str) -> OrcaResult<bool> {
    let gh = std::env::var("ORCA_GH_BIN").unwrap_or_else(|_| "gh".to_string());
    let output = Command::new(&gh)
        .args(["pr", "checks", pr_ref])
        .current_dir(repo)
        .output()
        .map_err(|e| OrcaError::Io(format!("failed to invoke `{gh} pr checks`: {e}")))?;
    Ok(output.status.success())
}

/// Merges a verified GitHub PR using the policy-selected merge strategy.
pub fn merge_github_pr(repo: &Path, pr_ref: &str, strategy: MergeStrategy) -> OrcaResult<()> {
    let gh = std::env::var("ORCA_GH_BIN").unwrap_or_else(|_| "gh".to_string());
    let flag = match strategy {
        MergeStrategy::Squash => "--squash",
        MergeStrategy::Merge => "--merge",
        MergeStrategy::Rebase => "--rebase",
    };
    run_cmd(repo, &gh, &["pr", "merge", pr_ref, flag])?;
    Ok(())
}

fn run_git_status_ok(repo: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_git(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    run_cmd(repo, "git", args)
}

fn run_cmd(repo: &Path, bin: &str, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new(bin)
        .args(args)
        .current_dir(repo)
        .output()
        .map_err(|e| OrcaError::Io(format!("failed to invoke `{bin} {:?}`: {e}", args)))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(OrcaError::Io(format!(
            "`{bin} {:?}` failed: {} {}",
            args,
            stderr.trim(),
            stdout.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
