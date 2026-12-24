use std::fs;
use std::path::{Path, PathBuf};

use orca_types::{OrcaError, OrcaResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Canonical Universal Skill directory name installed under `~/.agents/skills/`.
pub const WORKER_UNIVERSAL_SKILL_DIR_NAME: &str = "orca-kernel-worker";

/// Embedded Ephemeral Worker workflow guide served via `orca-kernel skills get worker`.
pub const WORKER_SKILL_MD: &str = r#"---
name: orca-kernel-worker
description: Ephemeral Worker workflow for orca-kernel inside a StablyAI Orca CoW Git Worktree — stage lease discovery, single Host MCP usage, write-frame discipline, and candidate verification handoff.
---

# Ephemeral Worker Loop (`orca-kernel`)

You are an **Ephemeral Authoring Worker** running inside an isolated StablyAI Orca CoW Git Worktree linked to a Control Bot Item (`--item <n>`).

## Decision Loop & Postconditions
1. **Context & Scope Grounding:** Read your task brief and projected Push Capsule once. Your assigned write frame `W_i` and stage identity are bound in `<worktree>/.orca/stage-lease.json` and automatically discovered by the single Host `orca-kernel` MCP server over `stdio`.
2. **Semantic Inspection & Scoped Implementation:** Use the `orca-kernel` MCP `lens` tool (`symbol`, `body`, `range`, `callers`, `thin_slice`) to inspect interfaces and callers with minimal token overhead, and apply mutations strictly inside your assigned write frame `W_i` (prefer MCP `edit_in_frame` for instant `<5ms` CST feedback). Keep Git-native `held_out_prefixes` untouched.
3. **Local Static & Test Oracles:** Run `orca-kernel radar --repo . --paths <changed_files>` and your scoped `cargo check` / `cargo clippy` / `cargo test` commands inside the worktree until all checks pass with zero warnings and zero panic macros in production code.
4. **Candidate Signal Handoff:** When ready, report completion via `orca orchestration send --type worker_done --outcome succeeded` with exact modified file paths and test results. Your `worker_done` signal is a **candidate** — the owning Control Bot triggers `orca-kernel` TCB verification to independently validate your diff, run sandboxed oracles, mint the TCB receipt, and settle the wave barrier.
"#;

/// Compact (~20-line) Universal Skill Hybrid Stub installed at `~/.agents/skills/orca-kernel-worker/SKILL.md`.
pub const WORKER_UNIVERSAL_STUB_MD: &str = r#"---
name: orca-kernel-worker
description: Universal hybrid stub for orca-kernel Ephemeral Workers inside StablyAI Orca worktrees. Loads version-locked workflow guidance directly from the local orca-kernel binary.
---

# `orca-kernel` Ephemeral Worker Stub

When executing a stage inside an `orca-kernel` managed repository or StablyAI Orca worktree:

1. Fetch the exact version-locked worker protocol from the installed binary:
   ```bash
   orca-kernel skills get worker
   ```
2. Use the Host `orca-kernel` MCP server (`lens`, `edit_in_frame`, `verify`, `checkpoint`) — it auto-discovers your worktree lease from `.orca/stage-lease.json` via `cwd`.
3. Modify files strictly within your assigned write frame `W_i`, leave `held_out_prefixes` untouched, verify locally, and emit `worker_done` as a candidate signal for TCB verification.
"#;

#[derive(Debug, Clone, Copy)]
struct EmbeddedReference {
    name: &'static str,
    content: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct EmbeddedSkillTopic {
    topic: &'static str,
    skill_slug: &'static str,
    skill_md: &'static str,
    references: &'static [EmbeddedReference],
}

const EMBEDDED_TOPICS: &[EmbeddedSkillTopic] = &[
    EmbeddedSkillTopic {
        topic: "lead",
        skill_slug: "task-and-program-orchestration",
        skill_md: include_str!(
            "../../../bot-packs/lead/skills/task-and-program-orchestration/SKILL.md"
        ),
        references: &[EmbeddedReference {
            name: "reconciliation-and-cli",
            content: include_str!(
                "../../../bot-packs/lead/skills/task-and-program-orchestration/references/reconciliation-and-cli.md"
            ),
        }],
    },
    EmbeddedSkillTopic {
        topic: "core",
        skill_slug: "platform-contract-and-docs",
        skill_md: include_str!(
            "../../../bot-packs/core/skills/platform-contract-and-docs/SKILL.md"
        ),
        references: &[EmbeddedReference {
            name: "interface-and-merge-queue",
            content: include_str!(
                "../../../bot-packs/core/skills/platform-contract-and-docs/references/interface-and-merge-queue.md"
            ),
        }],
    },
    EmbeddedSkillTopic {
        topic: "backend",
        skill_slug: "backend-domain-workflow",
        skill_md: include_str!(
            "../../../bot-packs/backend/skills/backend-domain-workflow/SKILL.md"
        ),
        references: &[EmbeddedReference {
            name: "domain-execution-and-oracles",
            content: include_str!(
                "../../../bot-packs/backend/skills/backend-domain-workflow/references/domain-execution-and-oracles.md"
            ),
        }],
    },
    EmbeddedSkillTopic {
        topic: "frontend",
        skill_slug: "frontend-ui-workflow",
        skill_md: include_str!(
            "../../../bot-packs/frontend/skills/frontend-ui-workflow/SKILL.md"
        ),
        references: &[EmbeddedReference {
            name: "ui-decoupling-and-testing",
            content: include_str!(
                "../../../bot-packs/frontend/skills/frontend-ui-workflow/references/ui-decoupling-and-testing.md"
            ),
        }],
    },
    EmbeddedSkillTopic {
        topic: "audit",
        skill_slug: "independent-topology-audit",
        skill_md: include_str!(
            "../../../bot-packs/audit/skills/independent-topology-audit/SKILL.md"
        ),
        references: &[EmbeddedReference {
            name: "audit-and-verdict-protocol",
            content: include_str!(
                "../../../bot-packs/audit/skills/independent-topology-audit/references/audit-and-verdict-protocol.md"
            ),
        }],
    },
    EmbeddedSkillTopic {
        topic: "ops",
        skill_slug: "workspace-lifecycle-ops",
        skill_md: include_str!(
            "../../../bot-packs/ops/skills/workspace-lifecycle-ops/SKILL.md"
        ),
        references: &[EmbeddedReference {
            name: "sre-and-governance",
            content: include_str!(
                "../../../bot-packs/ops/skills/workspace-lifecycle-ops/references/sre-and-governance.md"
            ),
        }],
    },
    EmbeddedSkillTopic {
        topic: "worker",
        skill_slug: WORKER_UNIVERSAL_SKILL_DIR_NAME,
        skill_md: WORKER_SKILL_MD,
        references: &[],
    },
];

/// Machine-readable summary of one embedded skill topic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillTopicInfo {
    pub topic: String,
    pub skill_slug: String,
    pub references: Vec<String>,
}

/// Lists all version-locked embedded skill topics and their references.
pub fn list_skill_topics() -> Vec<SkillTopicInfo> {
    EMBEDDED_TOPICS
        .iter()
        .map(|entry| SkillTopicInfo {
            topic: entry.topic.to_string(),
            skill_slug: entry.skill_slug.to_string(),
            references: entry
                .references
                .iter()
                .map(|r| r.name.to_string())
                .collect(),
        })
        .collect()
}

/// Retrieves a version-locked skill document (or one of its `references/*.md` sheets).
pub fn get_skill_document(topic: &str, reference: Option<&str>) -> OrcaResult<&'static str> {
    let norm_topic = topic.trim().to_ascii_lowercase();
    let Some(entry) = EMBEDDED_TOPICS
        .iter()
        .find(|t| t.topic == norm_topic || t.skill_slug == norm_topic)
    else {
        let available: Vec<&str> = EMBEDDED_TOPICS.iter().map(|t| t.topic).collect();
        return Err(OrcaError::NotFound(format!(
            "unknown skill topic '{topic}': expected one of [{}]",
            available.join(", ")
        )));
    };

    let Some(raw_ref) = reference else {
        return Ok(entry.skill_md);
    };

    let norm_ref = raw_ref
        .trim()
        .trim_start_matches("references/")
        .trim_end_matches(".md")
        .to_ascii_lowercase();

    entry
        .references
        .iter()
        .find(|r| r.name == norm_ref)
        .map(|r| r.content)
        .ok_or_else(|| {
            let available: Vec<&str> = entry.references.iter().map(|r| r.name).collect();
            if available.is_empty() {
                OrcaError::NotFound(format!(
                    "skill topic '{}' has no reference sheets (requested '{raw_ref}')",
                    entry.topic
                ))
            } else {
                OrcaError::NotFound(format!(
                    "unknown reference '{raw_ref}' for topic '{}': expected one of [{}]",
                    entry.topic,
                    available.join(", ")
                ))
            }
        })
}

/// Resolves the default Universal Worker Skill directory (`~/.agents/skills/orca-kernel-worker`).
pub fn default_worker_skill_dir() -> OrcaResult<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| {
            OrcaError::Validation(
                "unable to determine user home directory (HOME/USERPROFILE unset); pass --dir explicitly"
                    .to_string(),
            )
        })?;
    Ok(PathBuf::from(home)
        .join(".agents")
        .join("skills")
        .join(WORKER_UNIVERSAL_SKILL_DIR_NAME))
}

/// Atomically writes the compact Universal Worker Skill stub into `<target_dir>/SKILL.md`.
pub fn install_worker_skill_stub(target_dir: &Path) -> OrcaResult<PathBuf> {
    fs::create_dir_all(target_dir)?;
    let target_file = target_dir.join("SKILL.md");
    let tmp_file = target_dir.join(format!(".SKILL.md.orca-kernel.{}.tmp", std::process::id()));
    fs::write(&tmp_file, WORKER_UNIVERSAL_STUB_MD)?;
    fs::rename(&tmp_file, &target_file)?;
    Ok(target_file)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn lists_all_seven_topics_and_resolves_references() -> OrcaResult<()> {
        let topics = list_skill_topics();
        assert_eq!(topics.len(), 7);
        for t in ["lead", "core", "backend", "frontend", "audit", "ops", "worker"] {
            let doc = get_skill_document(t, None)?;
            assert!(doc.starts_with("---\n"));
        }
        let lead_ref = get_skill_document("lead", Some("reconciliation-and-cli"))?;
        assert!(lead_ref.contains("orca-kernel"));
        let lead_ref_md = get_skill_document("lead", Some("references/reconciliation-and-cli.md"))?;
        assert_eq!(lead_ref, lead_ref_md);
        assert!(get_skill_document("unknown-role", None).is_err());
        assert!(get_skill_document("lead", Some("nonexistent")).is_err());
        Ok(())
    }

    #[test]
    fn installs_worker_stub_atomically_as_regular_file() -> OrcaResult<()> {
        let tmp = TempDir::new()?;
        let dir = tmp.path().join("orca-kernel-worker");
        let path = install_worker_skill_stub(&dir)?;
        assert!(path.is_file());
        assert!(!fs::symlink_metadata(&path)?.file_type().is_symlink());
        let body = fs::read_to_string(&path)?;
        assert!(body.contains("name: orca-kernel-worker"));
        assert!(body.contains("orca-kernel skills get worker"));
        Ok(())
    }
}
