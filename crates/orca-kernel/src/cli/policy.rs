use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_intel::extract_rust_workspace_facts;
use orca_kernel::{
    backup_policy_bundle, default_policy_cache_root, has_policy_shadow_backup,
    restore_policy_bundle,
};
use orca_types::{
    CanonicalSpecIR, DEFAULT_REPO_CANONICAL_MD, DEFAULT_REPO_POLICY_LOCK, DEFAULT_REPO_POLICY_TOML,
    DEFAULT_REPO_SPEC_IR_TOML, DEFAULT_STATE_DIR, OrcaError, OrcaResult, WorkspacePolicy,
    ensure_git_info_exclude_orca, resolve_main_repo_root,
};
use orca_verify::{
    assess_policy_readiness, build_policy_lockfile, check_policy_drift, compile_spec_ir_to_policy,
    reconcile_policy_against_rust_facts,
};

use crate::cli::schema::handle_schema;
use crate::cli::write_file_creating_parents;

#[derive(Debug, Subcommand)]
pub enum PolicyCommands {
    /// Generate a starter Policy-as-Data manifest (`.orca/policy.toml`) for a repository.
    Init {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Starter template: `neutral` (repo-agnostic default) or `rust-multi-tier`.
        #[arg(long, default_value = "neutral")]
        preset: String,
        #[arg(long)]
        project_name: Option<String>,
        /// Optional output path (defaults to `<main_repo>/.orca/policy.toml`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print Draft 2020-12 JSON Schema (and optional example) for `.orca/policy.toml` or `.orca/spec.ir.toml`.
    Schema {
        /// Emit the `CanonicalSpecIR` (`.orca/spec.ir.toml`) schema instead of `.orca/policy.toml`.
        #[arg(long, default_value_t = false)]
        spec_ir: bool,
        #[arg(long, default_value_t = false)]
        example: bool,
    },
    /// Fast deterministic readiness check (`ready_locked`, `missing_policy`, `unconfigured_scaffold`, `unlocked`, `drifted`).
    Readiness {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Write extracted ground-truth facts to `<main_repo>/.orca/state/policy-facts.json` and ensure `.orca/` is git-excluded.
        #[arg(long, default_value_t = false)]
        write_facts: bool,
    },
    /// Deterministically compile `.orca/spec.ir.toml` + live Rust facts (0 LLM) into `.orca/policy.toml`, `.orca/SPEC-CANONICAL.md`, and `.orca/state/policy-dossier.md`.
    Compile {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Input Canonical Spec IR path (defaults to `<main_repo>/.orca/spec.ir.toml`).
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Compiled policy output path (defaults to `<main_repo>/.orca/policy.toml`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Read-only canonical Markdown output path (defaults to `<main_repo>/.orca/SPEC-CANONICAL.md`).
        #[arg(long)]
        canonical_md_out: Option<PathBuf>,
        /// 1-page ratification dossier output path (defaults to `<main_repo>/.orca/state/policy-dossier.md`).
        #[arg(long)]
        dossier_out: Option<PathBuf>,
    },
    /// Deterministically extract Rust compiler & workspace ground-truth facts (`cargo metadata`, `[workspace.lints]`, entrypoints, normative docs, git remotes).
    ExtractFacts {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run TCB 4-Quadrant Epistemic Reconciliation (`Q1 Verified`, `Q2a PlannedGuard`, `Q2b LegacyDebt`, `Q3 UncoveredReality`, `Q4 HardConflict`).
    Reconcile {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Reconcile and stamp a cryptographic `.orca/policy.lock` (refuses to lock if any `Q4 HardConflict` exists), ensure `.orca/` is excluded in `.git/info/exclude`, and mirror a shadow backup.
    Lock {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Optional lockfile output path (defaults to `<main_repo>/.orca/policy.lock`).
        #[arg(long)]
        lock_out: Option<PathBuf>,
    },
    /// Continuous Drift Gate: verify `.orca/policy.lock` against live `policy.toml`, `.orca/spec.ir.toml`, `Cargo.toml`, workspace members, and `AGENTS.md`/`docs/*`.
    Check {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Optional lockfile path (defaults to `<main_repo>/.orca/policy.lock`).
        #[arg(long)]
        lock: Option<PathBuf>,
    },
    /// Restore out-of-band `.orca/` governance files (`spec.ir.toml`, `policy.toml`, `policy.lock`, `SPEC-CANONICAL.md`) from the shadow backup cache after `git clean -fdx`.
    Restore {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Optional shadow cache root override (defaults to `$ORCA_KERNEL_HOME/policy-cache` or `~/.orca/kernel/policy-cache`).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
}

fn init_policy(
    repo: &Path,
    preset: &str,
    project_name: Option<&str>,
    out: Option<&Path>,
) -> OrcaResult<serde_json::Value> {
    let main_repo = resolve_main_repo_root(repo);
    let resolved_name = project_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            main_repo
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|s| !s.is_empty() && s != "." && s != "..")
        })
        .unwrap_or_else(|| "workspace".to_string());

    let policy = match preset {
        "neutral" => {
            let mut pol = WorkspacePolicy::neutral_default();
            pol.project_name = resolved_name;
            pol
        }
        "rust-multi-tier" => WorkspacePolicy::rust_multi_tier_starter(resolved_name),
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported policy preset '{other}': expected neutral|rust-multi-tier"
            )));
        }
    };

    let target_path = out
        .map(PathBuf::from)
        .unwrap_or_else(|| main_repo.join(DEFAULT_REPO_POLICY_TOML));
    write_file_creating_parents(&target_path, policy.to_toml_string()?)?;
    let git_excluded_orca = ensure_git_info_exclude_orca(&main_repo)?;

    Ok(serde_json::json!({
        "out_path": target_path.display().to_string(),
        "preset": preset,
        "project_name": policy.project_name,
        "format": "toml",
        "topology_rules": policy.topology.rules.len(),
        "entrypoint_limits": policy.radar.entrypoint_limits.len(),
        "forbidden_imports": policy.radar.forbidden_imports.len(),
        "required_roles": policy.pack_axioms.required_roles,
        "git_excluded_orca": git_excluded_orca,
    }))
}

pub fn handle_policy(action: PolicyCommands, explicit_policy: Option<&Path>) -> OrcaResult<()> {
    match action {
        PolicyCommands::Init {
            repo,
            preset,
            project_name,
            out,
        } => {
            let summary = init_policy(&repo, &preset, project_name.as_deref(), out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        PolicyCommands::Schema { spec_ir, example } => {
            handle_schema(if spec_ir { "spec-ir" } else { "policy" }, example)
        }
        PolicyCommands::Readiness { repo, write_facts } => {
            let main_repo = resolve_main_repo_root(&repo);
            let has_backup = has_policy_shadow_backup(&main_repo, None);
            let mut report = assess_policy_readiness(&main_repo, has_backup)?;
            if write_facts {
                let excluded_now = ensure_git_info_exclude_orca(&main_repo)?;
                if excluded_now {
                    report.git_excluded = true;
                }
                let facts = extract_rust_workspace_facts(&main_repo)?;
                let facts_path = main_repo.join(DEFAULT_STATE_DIR).join("policy-facts.json");
                write_file_creating_parents(&facts_path, serde_json::to_string_pretty(&facts)?)?;
                report.facts_path = Some(facts_path.display().to_string());
                report.raw_sources = facts
                    .normative_docs
                    .into_iter()
                    .map(|d| d.rel_path)
                    .collect();
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        PolicyCommands::Compile {
            repo,
            spec,
            out,
            canonical_md_out,
            dossier_out,
        } => {
            let main_repo = resolve_main_repo_root(&repo);
            let spec_path = spec.unwrap_or_else(|| main_repo.join(DEFAULT_REPO_SPEC_IR_TOML));
            let out_path = out.unwrap_or_else(|| main_repo.join(DEFAULT_REPO_POLICY_TOML));
            let canonical_path =
                canonical_md_out.unwrap_or_else(|| main_repo.join(DEFAULT_REPO_CANONICAL_MD));
            let dossier_path = dossier_out
                .unwrap_or_else(|| main_repo.join(DEFAULT_STATE_DIR).join("policy-dossier.md"));

            let spec_ir = CanonicalSpecIR::load_from_path(&spec_path)?;
            let facts = extract_rust_workspace_facts(&main_repo)?;
            let previous_policy = if out_path.is_file() {
                WorkspacePolicy::load_from_path(&out_path).ok()
            } else {
                None
            };

            let bundle =
                compile_spec_ir_to_policy(&main_repo, &spec_ir, &facts, previous_policy.as_ref())?;
            let _ = ensure_git_info_exclude_orca(&main_repo)?;
            write_file_creating_parents(&dossier_path, &bundle.dossier_markdown)?;

            if bundle.reconcile.ratifiable {
                write_file_creating_parents(&out_path, bundle.policy.to_toml_string()?)?;
                write_file_creating_parents(&canonical_path, &bundle.canonical_markdown)?;
            }

            let summary = serde_json::json!({
                "spec_path": spec_path.display().to_string(),
                "spec_ir_sha256": bundle.spec_ir_sha256,
                "policy_out": out_path.display().to_string(),
                "canonical_md_out": canonical_path.display().to_string(),
                "dossier_out": dossier_path.display().to_string(),
                "written": bundle.reconcile.ratifiable,
                "ratifiable": bundle.reconcile.ratifiable,
                "security_downgrades": bundle.security_downgrades,
                "reconcile": bundle.reconcile,
                "compiled_counts": {
                    "topology_rules": bundle.policy.topology.rules.len(),
                    "cargo_boundaries": bundle.policy.radar.cargo_boundaries.len(),
                    "forbidden_imports": bundle.policy.radar.forbidden_imports.len(),
                    "entrypoint_limits": bundle.policy.radar.entrypoint_limits.len(),
                    "verification_gates": bundle.policy.verification_gates.len(),
                }
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);

            if !bundle.reconcile.ratifiable {
                return Err(OrcaError::Verification(format!(
                    "policy compile blocked: {} Q4 HardConflict(s) must be resolved (see {})",
                    bundle.reconcile.hard_conflict_count,
                    dossier_path.display()
                )));
            }
            Ok(())
        }
        PolicyCommands::ExtractFacts { repo, out } => {
            let main_repo = resolve_main_repo_root(&repo);
            let facts = extract_rust_workspace_facts(&main_repo)?;
            let rendered = serde_json::to_string_pretty(&facts)?;
            if let Some(out_path) = out {
                write_file_creating_parents(&out_path, &rendered)?;
            }
            println!("{rendered}");
            Ok(())
        }
        PolicyCommands::Reconcile { repo, out } => {
            let main_repo = resolve_main_repo_root(&repo);
            let (pol, pol_src) = WorkspacePolicy::load_for_repo(&main_repo, explicit_policy)?;
            let facts = extract_rust_workspace_facts(&main_repo)?;
            let report =
                reconcile_policy_against_rust_facts(&main_repo, &pol, pol_src.as_deref(), &facts)?;
            let rendered = serde_json::to_string_pretty(&report)?;
            if let Some(out_path) = out {
                write_file_creating_parents(&out_path, &rendered)?;
            }
            println!("{rendered}");
            if !report.ratifiable {
                return Err(OrcaError::Verification(format!(
                    "policy reconciliation failed: {} Q4 HardConflict(s) must be resolved before ratification",
                    report.hard_conflict_count
                )));
            }
            Ok(())
        }
        PolicyCommands::Lock { repo, lock_out } => {
            let main_repo = resolve_main_repo_root(&repo);
            let (pol, pol_src) = WorkspacePolicy::load_for_repo(&main_repo, explicit_policy)?;
            let policy_path = pol_src.ok_or_else(|| {
                OrcaError::NotFound(format!(
                    "no policy manifest found at {} (pass --policy or create .orca/policy.toml first)",
                    main_repo.join(DEFAULT_REPO_POLICY_TOML).display()
                ))
            })?;
            let facts = extract_rust_workspace_facts(&main_repo)?;
            let report =
                reconcile_policy_against_rust_facts(&main_repo, &pol, Some(&policy_path), &facts)?;
            let lockfile = build_policy_lockfile(&main_repo, &pol, &policy_path, &facts, &report)?;
            let target_lock = lock_out.unwrap_or_else(|| main_repo.join(DEFAULT_REPO_POLICY_LOCK));
            let rendered = serde_json::to_string_pretty(&lockfile)?;
            write_file_creating_parents(&target_lock, &rendered)?;
            let _ = ensure_git_info_exclude_orca(&main_repo)?;
            if default_policy_cache_root().is_ok()
                && main_repo.join(DEFAULT_REPO_POLICY_TOML).is_file()
            {
                let _ = backup_policy_bundle(&main_repo, None)?;
            }
            println!("{rendered}");
            Ok(())
        }
        PolicyCommands::Check { repo, lock } => {
            let main_repo = resolve_main_repo_root(&repo);
            let (_pol, pol_src) = WorkspacePolicy::load_for_repo(&main_repo, explicit_policy)?;
            let policy_path = pol_src.unwrap_or_else(|| main_repo.join(DEFAULT_REPO_POLICY_TOML));
            let lock_path = lock.unwrap_or_else(|| main_repo.join(DEFAULT_REPO_POLICY_LOCK));
            let report = check_policy_drift(&main_repo, &policy_path, &lock_path)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.fresh {
                return Err(OrcaError::Verification(format!(
                    "policy drift detected: {} finding(s) in {}",
                    report.findings.len(),
                    lock_path.display()
                )));
            }
            Ok(())
        }
        PolicyCommands::Restore { repo, cache_dir } => {
            let report = restore_policy_bundle(&repo, cache_dir.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}
