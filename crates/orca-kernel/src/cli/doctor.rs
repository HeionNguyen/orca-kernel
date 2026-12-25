use std::path::PathBuf;

use orca_kernel::doctor::{DoctorOptions, render_doctor_text, run_doctor};
use orca_types::{OrcaError, OrcaResult};

use crate::cli::args::live_subcommand_names;

#[allow(clippy::too_many_arguments)]
pub fn handle_doctor(
    kernel_home: Option<PathBuf>,
    orca_bots_dir: Option<PathBuf>,
    worker_skill_dir: Option<PathBuf>,
    repo: Option<PathBuf>,
    orca_bin: Option<PathBuf>,
    orca_user_data_dir: Option<PathBuf>,
    timeout_secs: u64,
    format: String,
    strict: bool,
) -> OrcaResult<()> {
    let mut opts = DoctorOptions::from_defaults(
        repo,
        orca_bin,
        timeout_secs,
        live_subcommand_names(),
    )?;
    if let Some(kh) = kernel_home {
        opts.kernel_home = kh;
    }
    if let Some(ob) = orca_bots_dir {
        opts.orca_bots_dir = ob;
    }
    if let Some(ws) = worker_skill_dir {
        opts.worker_skill_dir = ws;
    }
    if let Some(ud) = orca_user_data_dir {
        opts.orca_user_data_dir = Some(ud);
    }

    let report = run_doctor(&opts)?;
    if format.eq_ignore_ascii_case("text") {
        print!("{}", render_doctor_text(&report));
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }

    if !report.overall_ok || (strict && report.warn_count > 0) {
        return Err(OrcaError::Verification(format!(
            "orca-kernel doctor reported {} failure(s) and {} warning(s)",
            report.fail_count, report.warn_count
        )));
    }
    Ok(())
}
