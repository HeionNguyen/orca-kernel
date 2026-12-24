use std::path::PathBuf;

use clap::Subcommand;
use orca_kernel::skills::{
    default_worker_skill_dir, get_skill_document, install_worker_skill_stub, list_skill_topics,
};
use orca_types::OrcaResult;

#[derive(Debug, Subcommand)]
pub enum SkillsCommands {
    /// List all version-locked embedded skill topics and reference sheets.
    List,
    /// Print a version-locked skill document (`lead`, `core`, `backend`, `frontend`, `audit`, `ops`, `worker`).
    Get {
        /// Skill topic name (`lead`, `core`, `backend`, `frontend`, `audit`, `ops`, or `worker`).
        topic: String,
        /// Optional reference sheet name under `references/` (e.g. `reconciliation-and-cli`).
        #[arg(long)]
        reference: Option<String>,
    },
    /// Atomically install the compact Universal Worker Skill stub (`~/.agents/skills/orca-kernel-worker/SKILL.md`).
    InstallWorkerStub {
        /// Optional target directory override (defaults to `~/.agents/skills/orca-kernel-worker`).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

pub fn handle_skills(action: SkillsCommands) -> OrcaResult<()> {
    match action {
        SkillsCommands::List => {
            let topics = list_skill_topics();
            println!("{}", serde_json::to_string_pretty(&topics)?);
            Ok(())
        }
        SkillsCommands::Get { topic, reference } => {
            let content = get_skill_document(&topic, reference.as_deref())?;
            print!("{content}");
            Ok(())
        }
        SkillsCommands::InstallWorkerStub { dir } => {
            let target_dir = match dir {
                Some(d) => d,
                None => default_worker_skill_dir()?,
            };
            let installed = install_worker_skill_stub(&target_dir)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "installed": installed.display().to_string(),
                }))?
            );
            Ok(())
        }
    }
}
