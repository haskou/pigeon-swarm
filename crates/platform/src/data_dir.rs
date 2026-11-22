// SPDX-License-Identifier: AGPL-3.0-only
//! The data directory of the node: created owner-only, and refused when
//! another local user could reach it (spec section 4.1, "The node").
//!
//! The node keeps its databases (`directory.db`, `mailboxes.db`, `intro.db`)
//! and its status file here, and every store reopens its file by path. A local
//! user who could write the directory, or any directory above it, could plant a
//! write-ahead log or a hot journal that `SQLite` replays when it opens the
//! file, or a status file that makes `health` report a healthy node. So
//! [`prepare`] (start) and [`check`] (`pigeon-node health`) judge:
//!
//! 1. **The ancestors** of the resolved path, from `/` down to the parent: each
//!    is owned by root or by the node's user, and is not writable by group or
//!    others unless it has the sticky bit (`/tmp`). A parent that is itself a
//!    symbolic link is resolved once, and everything below that uses the
//!    resolved path ([`DataDir::path`]).
//! 2. **The directory itself**, opened without following a link and judged on
//!    the open descriptor only (no second path lookup that a swap could
//!    outrun): it is a directory, owned by the node's user, with no group or
//!    other permission bit.
//! 3. **Its entries** (one level): each is owned by root or by the node's user,
//!    and a file (not a directory) has no second name, so a file planted or
//!    linked while the directory was loose does not survive a later
//!    `chmod 700`.
//!
//! A missing directory is created by [`prepare`] with mode `0700` (never
//! below a missing parent, and never inside an unsafe one); an existing
//! directory is never changed with `chmod`. Root, `CAP_DAC_OVERRIDE` and code
//! of the node's own user are outside the class "another local user" (threat
//! model sections 2.3 and 2.4), and file systems whose mode comes from mount
//! options (`vfat`, CIFS) are trusted as the kernel reports them.
//!
//! The check runs on Linux only. Extended ACLs of macOS and BSD and the DACLs of
//! Windows are not in `st_mode`, and the node ships as one Linux image (spec
//! section 4.1), so every other target gets [`DataDirError::Unsupported`]
//! instead of a check that silently does nothing.

use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-support"))]
use std::io;

/// A data directory that passed the checks of the module documentation.
///
/// Holds the **resolved** path (symbolic links of the parent followed once):
/// the node replaces its configured path with it before any store opens, so no
/// later open goes through a link that was swapped in after the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDir {
    path: PathBuf,
}

impl DataDir {
    /// The resolved path: the canonical parent joined with the final name.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Why a data directory was refused. Every message names the path as the
/// operator wrote it and the fix; none holds a secret (a path, a user id, a
/// mode).
#[derive(Debug, thiserror::Error)]
pub enum DataDirError {
    /// The path ends in `..` or is a root, so it names no directory of its own.
    #[error("data directory {}: the path has no final name; name the directory itself", .path.display())]
    NoName {
        /// The configured path.
        path: PathBuf,
    },
    /// The parent does not exist or cannot be resolved or inspected.
    #[error("data directory {}: its parent does not exist or cannot be resolved ({source}); create the parent first", .path.display())]
    ParentMissing {
        /// The configured path.
        path: PathBuf,
        /// Why the parent could not be resolved.
        source: std::io::Error,
    },
    /// An ancestor can be changed by a user other than root and the node's user.
    #[error(
        "data directory {}: its ancestor {} (owner uid {owner}, mode {mode:04o}) can be changed by a user other than root and the node's user (uid {user}); use a directory whose ancestors only root or uid {user} can write",
        .path.display(),
        .ancestor.display()
    )]
    UnsafeAncestor {
        /// The configured path.
        path: PathBuf,
        /// The ancestor that failed.
        ancestor: PathBuf,
        /// The owner of the ancestor.
        owner: u32,
        /// The permission bits of the ancestor.
        mode: u32,
        /// The user the node runs as.
        user: u32,
    },
    /// The directory does not exist (`check` creates nothing).
    #[error("data directory {} does not exist", .path.display())]
    Missing {
        /// The configured path.
        path: PathBuf,
    },
    /// The directory could not be created.
    #[error("cannot create the data directory {}: {source}", .path.display())]
    Create {
        /// The configured path.
        path: PathBuf,
        /// Why the create failed.
        source: std::io::Error,
    },
    /// The directory could not be opened or inspected.
    #[error("cannot open the data directory {}: {source}", .path.display())]
    Open {
        /// The configured path.
        path: PathBuf,
        /// Why the open failed.
        source: std::io::Error,
    },
    /// The directory could not be listed.
    #[error("cannot read the data directory {}: {source}", .path.display())]
    Read {
        /// The configured path.
        path: PathBuf,
        /// Why the listing failed.
        source: std::io::Error,
    },
    /// The final name is a symbolic link.
    #[error("data directory {} is a symbolic link; pass the directory it points to", .path.display())]
    Symlink {
        /// The configured path.
        path: PathBuf,
    },
    /// The final name is not a directory.
    #[error("data directory {} is not a directory", .path.display())]
    NotADirectory {
        /// The configured path.
        path: PathBuf,
    },
    /// The directory belongs to another user.
    #[error("data directory {} is owned by uid {owner}, not by the node's user (uid {user}); run chown {user} {}", .path.display(), .path.display())]
    NotOwned {
        /// The configured path.
        path: PathBuf,
        /// The owner of the directory.
        owner: u32,
        /// The user the node runs as.
        user: u32,
    },
    /// The group or other users have a permission bit on the directory.
    #[error("data directory {} has mode {mode:04o}: its group or other users can read, write or enter it; run chmod 700 {}", .path.display(), .path.display())]
    OpenToOthers {
        /// The configured path.
        path: PathBuf,
        /// The permission bits of the directory.
        mode: u32,
    },
    /// An entry of the directory belongs to a user other than root and the node.
    #[error(
        "data directory {} holds {entry}, owned by uid {owner}, neither root nor the node's user (uid {user}); another user may have planted it: remove it, or recreate the data directory",
        .path.display()
    )]
    ForeignEntry {
        /// The configured path.
        path: PathBuf,
        /// The name of the entry.
        entry: String,
        /// The owner of the entry.
        owner: u32,
        /// The user the node runs as.
        user: u32,
    },
    /// A file of the directory has more than one name.
    #[error(
        "data directory {} holds {entry}, which has {links} hard links: another user may keep a second name for it; recreate the data directory",
        .path.display()
    )]
    HardLinked {
        /// The configured path.
        path: PathBuf,
        /// The name of the entry.
        entry: String,
        /// The number of names of the file.
        links: u64,
    },
    /// This target has no permission check, so the node does not start on it.
    #[error(
        "data directory {}: the permission check runs only on Linux, and the node runs only on Linux (spec section 4.1)",
        .path.display()
    )]
    Unsupported {
        /// The configured path.
        path: PathBuf,
    },
}

/// Creates the data directory when it is missing (mode `0700`, its parent must
/// exist) and checks it, for the start of the node.
///
/// # Errors
///
/// [`DataDirError`]: the path names nothing, the parent is missing or unsafe,
/// the directory is a link, not a directory, not the node user's, open to the
/// group or others, or holds an entry of a foreign user or a file with a
/// second name; on every target but Linux, [`DataDirError::Unsupported`].
pub fn prepare(path: &Path) -> Result<DataDir, DataDirError> {
    #[cfg(target_os = "linux")]
    {
        linux::prepare_as(path, true, linux::effective_user())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DataDirError::Unsupported {
            path: path.to_owned(),
        })
    }
}

/// The checks of [`prepare`] without creating anything, for
/// `pigeon-node health`: a missing directory is [`DataDirError::Missing`].
///
/// # Errors
///
/// The same as [`prepare`], and [`DataDirError::Missing`].
pub fn check(path: &Path) -> Result<DataDir, DataDirError> {
    #[cfg(target_os = "linux")]
    {
        linux::prepare_as(path, false, linux::effective_user())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DataDirError::Unsupported {
            path: path.to_owned(),
        })
    }
}

/// Sets the permission bits of `path` (unix), for the tests that need a loose
/// or a sticky directory. Returns `false` where the platform keeps no
/// permission bits, so a caller carries no `cfg` (like
/// [`crate::key_files::permission_bits`], which reads them back). Compiled only
/// with the `test-support` feature (and in this crate's own tests).
///
/// # Errors
///
/// The permissions cannot be changed.
#[cfg(any(test, feature = "test-support"))]
pub fn set_permission_bits(path: &Path, mode: u32) -> io::Result<bool> {
    set_bits(path, mode)
}

/// A temporary directory that the node accepts as its data directory: mode
/// `0700` where the platform keeps permission bits. `tempfile::tempdir()` makes
/// `0777 & !umask` (`0755` under the usual `umask`), which the node refuses, so
/// every test that gives a temporary directory to the node binary takes it from
/// here. Compiled only with the `test-support` feature (and in this crate's own
/// tests).
///
/// # Errors
///
/// The directory cannot be created or its mode cannot be set.
#[cfg(any(test, feature = "test-support"))]
pub fn private_tempdir() -> io::Result<tempfile::TempDir> {
    let directory = tempfile::tempdir()?;
    set_bits(directory.path(), 0o700)?;
    Ok(directory)
}

#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(
    not(unix),
    allow(
        clippy::unnecessary_wraps,
        reason = "same fallible signature as the unix version, so callers do not branch on the platform"
    )
)]
fn set_bits(path: &Path, mode: u32) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        #[expect(
            clippy::disallowed_methods,
            reason = "the test-support mode setter of a data directory, so a node test needs no platform cfg"
        )]
        let changed = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        changed.map(|()| true)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(false)
    }
}
