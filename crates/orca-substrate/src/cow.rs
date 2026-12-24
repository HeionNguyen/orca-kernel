use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use orca_types::{OrcaError, OrcaResult, ProvisionMethod, is_ignored_workspace_rel_path};
use serde::{Deserialize, Serialize};

use crate::snapshot::TreeSnapshot;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSlotMeta {
    slot_id: String,
    provision_method: ProvisionMethod,
    provision_ms: u64,
    base_snapshot: TreeSnapshot,
}

/// Active persistent CoW shadow slot handle.
///
/// Notice `target_dir` and `tmp_dir` live strictly OUTSIDE `slot_root` so warm Cargo/sccache
/// incremental build caches survive slot resets and never pollute workspace diffs.
#[derive(Debug, Clone)]
pub struct SlotHandle {
    pub slot_id: String,
    pub slot_root: PathBuf,
    pub target_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub provision_method: ProvisionMethod,
    pub provision_ms: u64,
    pub base_snapshot: TreeSnapshot,
}

/// Manages persistent CoW shadow slots for parallel workers (`T-CoW` Block 2).
#[derive(Debug, Clone)]
pub struct SlotManager {
    slots_base_dir: PathBuf,
    targets_base_dir: PathBuf,
    tmp_base_dir: PathBuf,
    meta_base_dir: PathBuf,
}

impl SlotManager {
    /// Initializes a `SlotManager` rooted inside `state_root` (e.g. `.orca/state`).
    pub fn new(state_root: impl AsRef<Path>) -> OrcaResult<Self> {
        let base = state_root.as_ref().to_path_buf();
        let slots_base_dir = base.join("slots");
        let targets_base_dir = base.join("targets");
        let tmp_base_dir = base.join("tmp");
        let meta_base_dir = base.join("meta");
        fs::create_dir_all(&slots_base_dir)?;
        fs::create_dir_all(&targets_base_dir)?;
        fs::create_dir_all(&tmp_base_dir)?;
        fs::create_dir_all(&meta_base_dir)?;
        Ok(Self {
            slots_base_dir,
            targets_base_dir,
            tmp_base_dir,
            meta_base_dir,
        })
    }

    /// Provisions (or cleanly resets) a CoW shadow slot for `slot_id` cloned from `repo_root`.
    ///
    /// Preserves the slot's warm `CARGO_TARGET_DIR` outside the rollback tree.
    pub fn provision_slot(&self, slot_id: &str, repo_root: &Path) -> OrcaResult<SlotHandle> {
        validate_slot_id(slot_id)?;
        if !repo_root.exists() {
            return Err(OrcaError::NotFound(format!(
                "source repository does not exist: {}",
                repo_root.display()
            )));
        }

        let started = Instant::now();
        let slot_root = self.slots_base_dir.join(slot_id);
        let target_dir = self.targets_base_dir.join(slot_id);
        let tmp_dir = self.tmp_base_dir.join(slot_id);

        if slot_root.exists() {
            fs::remove_dir_all(&slot_root)?;
        }
        fs::create_dir_all(&slot_root)?;
        fs::create_dir_all(&target_dir)?;
        fs::create_dir_all(&tmp_dir)?;

        let provision_method = clone_workspace_tree(repo_root, &slot_root)?;
        let base_snapshot = TreeSnapshot::capture(&slot_root)?;
        let provision_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let meta = PersistedSlotMeta {
            slot_id: slot_id.to_string(),
            provision_method,
            provision_ms,
            base_snapshot: base_snapshot.clone(),
        };
        let meta_path = self.meta_base_dir.join(format!("{slot_id}.json"));
        fs::write(&meta_path, serde_json::to_vec_pretty(&meta)?)?;

        Ok(SlotHandle {
            slot_id: slot_id.to_string(),
            slot_root,
            target_dir,
            tmp_dir,
            provision_method,
            provision_ms,
            base_snapshot,
        })
    }

    /// Prepares a clean, empty slot directory while preserving any warm external `CARGO_TARGET_DIR`.
    pub fn prepare_empty_slot(&self, slot_id: &str) -> OrcaResult<(PathBuf, PathBuf, PathBuf)> {
        validate_slot_id(slot_id)?;
        let slot_root = self.slots_base_dir.join(slot_id);
        let target_dir = self.targets_base_dir.join(slot_id);
        let tmp_dir = self.tmp_base_dir.join(slot_id);
        if slot_root.exists() {
            fs::remove_dir_all(&slot_root)?;
        }
        fs::create_dir_all(&slot_root)?;
        fs::create_dir_all(&target_dir)?;
        fs::create_dir_all(&tmp_dir)?;
        Ok((slot_root, target_dir, tmp_dir))
    }

    /// Captures the base snapshot and persists metadata for a custom-materialized slot (e.g. `git archive <base_sha>`).
    pub fn finalize_custom_slot(
        &self,
        slot_id: &str,
        slot_root: PathBuf,
        target_dir: PathBuf,
        tmp_dir: PathBuf,
        provision_method: ProvisionMethod,
        provision_ms: u64,
    ) -> OrcaResult<SlotHandle> {
        let base_snapshot = TreeSnapshot::capture(&slot_root)?;
        let meta = PersistedSlotMeta {
            slot_id: slot_id.to_string(),
            provision_method,
            provision_ms,
            base_snapshot: base_snapshot.clone(),
        };
        let meta_path = self.meta_base_dir.join(format!("{slot_id}.json"));
        fs::write(&meta_path, serde_json::to_vec_pretty(&meta)?)?;
        Ok(SlotHandle {
            slot_id: slot_id.to_string(),
            slot_root,
            target_dir,
            tmp_dir,
            provision_method,
            provision_ms,
            base_snapshot,
        })
    }

    /// Loads an existing provisioned CoW slot handle along with its persisted `base_snapshot`.
    pub fn load_slot(&self, slot_id: &str) -> OrcaResult<SlotHandle> {
        validate_slot_id(slot_id)?;
        let slot_root = self.slots_base_dir.join(slot_id);
        if !slot_root.is_dir() {
            return Err(OrcaError::NotFound(format!(
                "slot '{slot_id}' does not exist at {}",
                slot_root.display()
            )));
        }
        let target_dir = self.targets_base_dir.join(slot_id);
        let tmp_dir = self.tmp_base_dir.join(slot_id);
        fs::create_dir_all(&target_dir)?;
        fs::create_dir_all(&tmp_dir)?;

        let meta_path = self.meta_base_dir.join(format!("{slot_id}.json"));
        let (provision_method, provision_ms, base_snapshot) = if meta_path.is_file() {
            let meta: PersistedSlotMeta = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;
            (meta.provision_method, meta.provision_ms, meta.base_snapshot)
        } else {
            (
                ProvisionMethod::TreeCopyFallback,
                0,
                TreeSnapshot::capture(&slot_root)?,
            )
        };

        Ok(SlotHandle {
            slot_id: slot_id.to_string(),
            slot_root,
            target_dir,
            tmp_dir,
            provision_method,
            provision_ms,
            base_snapshot,
        })
    }

    /// Lists all active provisioned slot IDs under this `SlotManager`.
    pub fn list_slots(&self) -> OrcaResult<Vec<String>> {
        let mut ids = Vec::new();
        if self.slots_base_dir.is_dir() {
            for entry in fs::read_dir(&self.slots_base_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    ids.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Removes a slot's workspace tree while optionally retaining or removing its Cargo target cache.
    pub fn remove_slot(&self, slot_id: &str, remove_target_cache: bool) -> OrcaResult<()> {
        validate_slot_id(slot_id)?;
        let slot_root = self.slots_base_dir.join(slot_id);
        if slot_root.exists() {
            fs::remove_dir_all(&slot_root)?;
        }
        let tmp_dir = self.tmp_base_dir.join(slot_id);
        if tmp_dir.exists() {
            fs::remove_dir_all(&tmp_dir)?;
        }
        let meta_path = self.meta_base_dir.join(format!("{slot_id}.json"));
        if meta_path.is_file() {
            let _ = fs::remove_file(&meta_path);
        }
        if remove_target_cache {
            let target_dir = self.targets_base_dir.join(slot_id);
            if target_dir.exists() {
                fs::remove_dir_all(&target_dir)?;
            }
        }
        Ok(())
    }
}

fn validate_slot_id(slot_id: &str) -> OrcaResult<()> {
    if slot_id.is_empty()
        || !slot_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(OrcaError::Validation(format!(
            "invalid slot_id '{slot_id}': must be non-empty ASCII [a-zA-Z0-9_-]"
        )));
    }
    Ok(())
}

/// Clones `src_root` into `dst_root` excluding `.git`, `target`, `node_modules`, and `.orca/state`.
/// Uses APFS `clonefile(2)` on macOS, `FICLONE` ioctl on Linux when supported by the FS,
/// and falls back cleanly to portable recursive copy.
fn clone_workspace_tree(src_root: &Path, dst_root: &Path) -> OrcaResult<ProvisionMethod> {
    let mut stats = CloneStats::default();
    clone_dir_recursive(src_root, src_root, dst_root, &mut stats)?;

    if stats.apfs_clones > 0 && stats.fallbacks == 0 {
        Ok(ProvisionMethod::ApfsClonefile)
    } else if stats.linux_reflinks > 0 && stats.fallbacks == 0 {
        Ok(ProvisionMethod::LinuxReflink)
    } else {
        Ok(ProvisionMethod::TreeCopyFallback)
    }
}

#[derive(Default)]
struct CloneStats {
    apfs_clones: u64,
    linux_reflinks: u64,
    fallbacks: u64,
}

fn clone_dir_recursive(
    src_root: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    stats: &mut CloneStats,
) -> OrcaResult<()> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        if let Ok(rel) = src_path.strip_prefix(src_root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if is_ignored_workspace_rel_path(&rel_str) {
                continue;
            }
        }
        if ft.is_dir() {
            fs::create_dir_all(&dst_path)?;
            clone_dir_recursive(src_root, &src_path, &dst_path, stats)?;
        } else if ft.is_file() {
            clone_single_file(&src_path, &dst_path, stats)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn clone_single_file(src: &Path, dst: &Path, stats: &mut CloneStats) -> OrcaResult<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    unsafe extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
    }

    if let (Ok(c_src), Ok(c_dst)) = (
        CString::new(src.as_os_str().as_bytes()),
        CString::new(dst.as_os_str().as_bytes()),
    ) {
        // SAFETY: Both CString pointers are valid NUL-terminated paths for the duration of the syscall.
        let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
        if rc == 0 {
            stats.apfs_clones += 1;
            return Ok(());
        }
    }
    fs::copy(src, dst)?;
    stats.fallbacks += 1;
    Ok(())
}

#[cfg(target_os = "linux")]
fn clone_single_file(src: &Path, dst: &Path, stats: &mut CloneStats) -> OrcaResult<()> {
    use std::os::unix::io::AsRawFd;

    // Linux ioctl FICLONE = _IOW(0x94, 9, int) = 0x40049409
    const FICLONE: libc::c_ulong = 0x4004_9409;

    let src_file = fs::File::open(src)?;
    let dst_file = fs::File::create(dst)?;
    // SAFETY: Both file descriptors are open regular files owned by this stack frame.
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
    if rc == 0 {
        if let Ok(meta) = src_file.metadata() {
            let _ = dst_file.set_permissions(meta.permissions());
        }
        stats.linux_reflinks += 1;
        return Ok(());
    }
    drop(dst_file);
    drop(src_file);
    fs::copy(src, dst)?;
    stats.fallbacks += 1;
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn clone_single_file(src: &Path, dst: &Path, stats: &mut CloneStats) -> OrcaResult<()> {
    fs::copy(src, dst)?;
    stats.fallbacks += 1;
    Ok(())
}
