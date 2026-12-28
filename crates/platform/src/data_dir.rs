// SPDX-License-Identifier: AGPL-3.0-only
//! The data directory of the node: created owner-only, and refused when another
//! local user could reach it (spec section 4.1, "The node"): such a user could
//! plant a write-ahead log, a hot journal or a status file.
//!
//! [`prepare`] (start) and [`check`] (`pigeon-node health`) judge, in order:
//! the ancestors of the resolved path (owned by root or the node's user, not
//! group- or other-writable unless sticky; a symbolic-link parent resolved
//! once, [`DataDir::path`]); the directory itself, opened without following a
//! link and judged on the descriptor only (a directory of the node's user, no
//! group or other bit); its entries, one level (owned by root or the node's
//! user, a file has no second name). A missing directory is created `0700`,
//! never below a missing or unsafe parent; an existing one is never changed
//! with `chmod`. One unix body for Linux and macOS (module `unix`); on macOS
//! the directory, each ancestor and each entry is also refused when its
//! extended ACL grants access or cannot be read (module `owner_only`); other
//! targets get [`DataDirError::Unsupported`].
//! [`prepare_locked`] and [`check_locked`] add the exclusive lock of the data
//! directory between the directory and its entries (module `locked`).
//! [`prepare_held`] is [`prepare`] for the folder of a profile, under the lock
//! of the program that runs on it (module `profile_folder`).
//! The threat class: ADR 0004 section 13.6, `data_dir.rs`.

use std::io;
use std::path::{Path, PathBuf};

use crate::AclRefusal;

mod locked;
mod profile_folder;
#[cfg(test)]
mod tests;
#[cfg(unix)]
pub(crate) mod unix;

pub use locked::{DataDirLock, check_locked, prepare_locked};
pub use profile_folder::{HeldFolderError, prepare_held};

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
    /// On macOS: the extended ACL of the directory, an ancestor or an entry
    /// has an allow entry, which macOS checks before the mode bits, or cannot
    /// be read.
    #[error("data directory {}: {}", .path.display(), .reason.refusal_of(.object.display()))]
    ExtendedAcl {
        /// The configured path.
        path: PathBuf,
        /// The directory, ancestor or entry whose ACL was refused.
        object: PathBuf,
        /// Why it was refused.
        reason: AclRefusal,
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
    /// A file of the directory has more than one name. Who made the second one
    /// is not known, and removing the wrong one can lose the file.
    #[error(
        "data directory {} holds {entry}, which has {links} hard links: this program, a copy or backup program, or a person who could reach the directory may have made the second name; find the other name before you remove one",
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
    /// Another process, or another handle in this one, holds the lock of the
    /// data directory.
    #[error("data directory {} is in use: another node or command holds its lock; stop it first, or use another data directory", .path.display())]
    Locked {
        /// The configured path.
        path: PathBuf,
    },
    /// The lock sidecar of the data directory could not be opened or locked.
    #[error("cannot lock the data directory {}: its lock file node.lock cannot be opened or locked; check that it is a plain file of the node's user", .path.display())]
    Lock {
        /// The configured path.
        path: PathBuf,
        /// Why the lock could not be taken.
        source: std::io::Error,
    },
    /// A temporary file of a key file could not be removed.
    #[error("data directory {}: cannot remove the leftover temporary file {entry} of a key file; remove it by hand", .path.display())]
    Sweep {
        /// The configured path.
        path: PathBuf,
        /// The name of the temporary file.
        entry: String,
        /// Why the removal failed.
        source: std::io::Error,
    },
    /// This target has no permission check, or the call is one of the node,
    /// which runs only on Linux.
    #[error(
        "data directory {}: not supported on this platform; the node runs only on Linux (spec section 4.1)",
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
/// second name; off unix, [`DataDirError::Unsupported`].
pub fn prepare(path: &Path) -> Result<DataDir, DataDirError> {
    #[cfg(unix)]
    {
        unix::prepare_as(path, true, crate::place_check::effective_user())
    }
    #[cfg(not(unix))]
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
    #[cfg(unix)]
    {
        unix::prepare_as(path, false, crate::place_check::effective_user())
    }
    #[cfg(not(unix))]
    {
        Err(DataDirError::Unsupported {
            path: path.to_owned(),
        })
    }
}

/// Gives the complete new folder `staging` its final name `folder`, on the disk
/// before this returns: every file in it, the folder, the rename and the entry, in
/// this order. A power cut leaves the whole folder under its name or no such name.
///
/// # Errors
///
/// The first step that fails. The folder may then be under either name, and it is
/// not proven to be on the disk; [`io::ErrorKind::Unsupported`] off unix.
pub fn name_complete_folder(staging: &Path, folder: &Path) -> io::Result<()> {
    pigeon_fsio::barrier::name_folder(staging, folder)
}

/// Puts the entry of the new folder `folder` on the disk, so a power cut cannot take
/// the folder away with what is made in it after this returns.
///
/// # Errors
///
/// The directory that holds `folder` cannot be synced;
/// [`io::ErrorKind::Unsupported`] off unix.
pub fn keep_new_folder(folder: &Path) -> io::Result<()> {
    pigeon_fsio::barrier::keep_folder(folder)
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
    pigeon_fsio::owner_only::set_mode_for_a_test(path, mode)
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
    pigeon_fsio::owner_only::restrict_directory_to_owner(directory.path())?;
    Ok(directory)
}
