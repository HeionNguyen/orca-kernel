use std::path::{Path, PathBuf};

use orca_kernel::mcp::serve_mcp_stdio;
use orca_kernel::mcp_autodiscover::{AutoDiscoverConfig, AutoDiscoverMcpHandler};
use orca_kernel::sync_bots::default_kernel_packs_dir;
use orca_types::{OrcaError, OrcaResult};

pub struct ServeMcpArgs {
    pub cwd: Option<PathBuf>,
    pub packs_dir: Option<PathBuf>,
    pub strict_kernel: bool,
}

/// Runs the single Host `orca-kernel serve-mcp` gateway over `stdio` with 3-context `cwd` auto-discovery.
///
/// Never writes banners or diagnostics to `stdout` (reserved exclusively for MCP JSON-RPC framing).
pub fn handle_serve_mcp(args: ServeMcpArgs, explicit_policy: Option<&Path>) -> OrcaResult<()> {
    let cwd = match args.cwd {
        Some(dir) => dir,
        None => std::env::current_dir()?,
    };
    let packs_dir = match args.packs_dir {
        Some(dir) => dir,
        None => default_kernel_packs_dir()?,
    };
    let handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd,
        packs_dir,
        strict_kernel: args.strict_kernel,
        explicit_policy: explicit_policy.map(Path::to_path_buf),
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| OrcaError::Internal(format!("tokio runtime init failed: {e}")))?;
    rt.block_on(serve_mcp_stdio(handler))
}
