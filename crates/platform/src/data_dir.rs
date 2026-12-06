// SPDX-License-Identifier: AGPL-3.0-only
//! The data directory of the node: created owner-only, and refused when another
//! local user could reach it (spec section 4.1, "The node"): such a user could
//! plant a write-ahead log, a hot journal or a status file.
//!
//! [`prepare`] (start) and [`check`] (`pigeon-node health`) judge, in order:
//! the ancestors of the resolved path (owned by root or the node's user, not
//! group- or other-writable unless sticky; a symbolic-link parent resolved
//! once, [`DataDir::path`]); the directory itself, opened without following a
//! link and judged on the descriptor only: first its volume (the two gates of
//! `key_files::volume`: a local type that keeps the owner of each file, so no
//! network share, host share, overlay or FUSE), then a directory of the node's
//! user with no group or other bit; its entries, one level (on the device of
//! the directory, so no mount point; no symbolic link; owned by root or the
//! node's user; a file has no second name). A missing directory is created `0700`, never below a
//! missing or unsafe parent and never on a volume the gates refuse; an existing
//! one is never changed with `chmod`. Linux only: other targets get
//! [`DataDirError::Unsupported`]. The threat class: ADR 0004 section 13.6,
//! `data_dir.rs`.

use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(test)]
mod off_linux_tests;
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
    #[error("data directory {}: its parent does not exist or cannot be resolved; create the parent first", .path.display())]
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
    #[error("cannot create the data directory {}", .path.display())]
    Create {
        /// The configured path.
        path: PathBuf,
        /// Why the create failed.
        source: std::io::Error,
    },
    /// The directory could not be opened or inspected.
    #[error("cannot open the data directory {}", .path.display())]
    Open {
        /// The configured path.
        path: PathBuf,
        /// Why the open failed.
        source: std::io::Error,
    },
    /// The directory could not be listed.
    #[error("cannot read the data directory {}", .path.display())]
    Read {
        /// The configured path.
        path: PathBuf,
        /// Why the listing failed.
        source: std::io::Error,
    },
    /// The volume of the directory (or of the parent it would be created in)
    /// is not one that keeps the owner of each file and enforces the mode it
    /// shows (module `key_files::volume`): on it the checks below prove nothing.
    #[error(
        "data directory {}: its volume is not a local file system that keeps the owner of each file (a network share, a host share of a virtual machine or of Docker Desktop, an overlay, FUSE or a type not known to the node); use a directory on a local disk (ext2/3/4, xfs, btrfs, bcachefs) or a tmpfs",
        .path.display()
    )]
    Volume {
        /// The configured path.
        path: PathBuf,
        /// Why the volume was refused.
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
    /// An entry of the directory is on another volume than the directory: a
    /// mount point, whose volume nothing judged.
    #[error(
        "data directory {} holds {entry}, which is on another volume (a mount point): the node keeps its files only on the volume of the data directory; remove the mount",
        .path.display()
    )]
    MountedEntry {
        /// The configured path.
        path: PathBuf,
        /// The name of the entry.
        entry: String,
    },
    /// An entry of the directory is a symbolic link: a store opened through it
    /// would sit wherever it points, on a volume nothing judged.
    #[error(
        "data directory {} holds {entry}, a symbolic link: the node keeps its files only in the data directory itself; remove the link",
        .path.display()
    )]
    LinkedEntry {
        /// The configured path.
        path: PathBuf,
        /// The name of the entry.
        entry: String,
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
/// the volume is refused, the directory is a link, not a directory, not the
/// node user's, open to the group or others, or holds a mount point, a
/// symbolic link, an entry of a foreign user or a file with a second name; on
/// every target but Linux, [`DataDirError::Unsupported`].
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
