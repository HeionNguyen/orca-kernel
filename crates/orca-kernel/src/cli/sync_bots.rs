use std::collections::BTreeMap;
use std::path::PathBuf;

use orca_kernel::skills::default_worker_skill_dir;
use orca_kernel::sync_bots::{
    SyncBotsOptions, default_kernel_packs_dir, default_orca_bots_dir, sync_orca_bots,
};
use orca_types::{OrcaError, OrcaResult};

pub struct SyncBotsArgs {
    pub packs_dir: Option<PathBuf>,
    pub orca_bots_dir: Option<PathBuf>,
    pub mappings: Vec<String>,
    pub worker_skill_dir: Option<PathBuf>,
    pub skip_worker_skill: bool,
    pub dry_run: bool,
}

pub fn handle_sync_bots(args: SyncBotsArgs) -> OrcaResult<()> {
    let packs_dir = match args.packs_dir {
        Some(p) => p,
        None => default_kernel_packs_dir()?,
    };
    let orca_bots_dir = match args.orca_bots_dir {
        Some(p) => p,
        None => default_orca_bots_dir()?,
    };
    let mut role_mappings = BTreeMap::new();
    for entry in &args.mappings {
        let Some((raw_role, raw_target)) = entry.split_once('=') else {
            return Err(OrcaError::Validation(format!(
                "invalid --map entry '{entry}': expected <role>=<bot-name-or-id-or-folder>"
            )));
        };
        let role = raw_role.trim().to_ascii_lowercase();
        let target = raw_target.trim().to_string();
        if role.is_empty() || target.is_empty() {
            return Err(OrcaError::Validation(format!(
                "invalid --map entry '{entry}': both role and target must be non-empty"
            )));
        }
        if role_mappings.insert(role.clone(), target).is_some() {
            return Err(OrcaError::Validation(format!(
                "duplicate --map entry for role '{role}'"
            )));
        }
    }

    let worker_skill_dir = if args.skip_worker_skill {
        None
    } else {
        match args.worker_skill_dir {
            Some(dir) => Some(dir),
            None => Some(default_worker_skill_dir()?),
        }
    };

    let report = sync_orca_bots(&SyncBotsOptions {
        packs_dir,
        orca_bots_dir,
        role_mappings,
        worker_skill_dir,
        dry_run: args.dry_run,
    })?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
