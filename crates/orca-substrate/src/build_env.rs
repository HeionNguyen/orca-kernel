use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::cow::SlotHandle;

/// Hermetic per-slot build environment (`CARGO_TARGET_DIR` outside rollback tree + `sccache` + offline lock).
#[derive(Debug, Clone)]
pub struct HermeticBuildEnv {
    pub env_vars: BTreeMap<String, String>,
    pub sccache_enabled: bool,
    pub offline: bool,
}

impl HermeticBuildEnv {
    /// Builds a hermetic environment map for `slot`.
    ///
    /// When `offline == true` (network-isolated OS sandbox such as macOS Seatbelt `(deny network*)`
    /// or Linux `bwrap --unshare-net`), external compiler wrapper daemons like `sccache` are
    /// explicitly disabled via empty `RUSTC_WRAPPER` / `CARGO_BUILD_RUSTC_WRAPPER` (and workspace
    /// wrapper equivalents) so `~/.cargo/config.toml` `[build] rustc-wrapper = "sccache"` cannot
    /// fail with `EPERM` attempting localhost IPC. Build speed is preserved by the warm external
    /// `CARGO_TARGET_DIR` outside the rollback tree.
    pub fn for_slot(slot: &SlotHandle, offline: bool) -> Self {
        let mut env_vars = BTreeMap::new();
        env_vars.insert(
            "CARGO_TARGET_DIR".to_string(),
            slot.target_dir.to_string_lossy().into_owned(),
        );
        env_vars.insert(
            "TMPDIR".to_string(),
            slot.tmp_dir.to_string_lossy().into_owned(),
        );

        let sccache_enabled = if offline {
            env_vars.insert("CARGO_NET_OFFLINE".to_string(), "1".to_string());
            env_vars.insert("RUSTC_WRAPPER".to_string(), String::new());
            env_vars.insert("CARGO_BUILD_RUSTC_WRAPPER".to_string(), String::new());
            env_vars.insert("RUSTC_WORKSPACE_WRAPPER".to_string(), String::new());
            env_vars.insert(
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER".to_string(),
                String::new(),
            );
            false
        } else {
            env_vars.insert(
                "SCCACHE_BASEDIRS".to_string(),
                slot.slot_root.to_string_lossy().into_owned(),
            );
            if let Some(path) = find_executable_on_path("sccache") {
                env_vars.insert(
                    "RUSTC_WRAPPER".to_string(),
                    path.to_string_lossy().into_owned(),
                );
                env_vars.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());
                true
            } else {
                false
            }
        };

        Self {
            env_vars,
            sccache_enabled,
            offline,
        }
    }
}

/// Scans `PATH` for an executable binary without spawning external `which` subprocesses.
pub fn find_executable_on_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = candidate.metadata()
                    && (meta.permissions().mode() & 0o111) != 0
                {
                    return Some(candidate);
                }
            }
            #[cfg(not(unix))]
            {
                return Some(candidate);
            }
        }
    }
    None
}
