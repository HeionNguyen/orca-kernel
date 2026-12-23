//! Thin binary entrypoint for `orca-kernel` (`<= 150` lines; zero business logic).

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::entrypoint()
}
