// SPDX-License-Identifier: AGPL-3.0-only
//! The operator key file (ADR 0031 section 5.1): the reader the start uses and
//! the create that the host command uses.
//!
//! [`read_operator_key`] resolves the path (canonical parent plus final name),
//! opens it through `pigeon_fsio::key_file` (never through a final link, never
//! blocking), judges the open descriptor (a regular file of the node's user, no
//! group or other bit, one hard link, exactly 32 bytes), checks the parent
//! chain by the rule of the data directory and that no ancestor is the data
//! directory itself, and only then reads the 32 bytes straight into a
//! [`LockedBytes`] block, refusing a 33rd byte. The key never passes through a
//! `Vec`, a `String` or a buffered reader. The all-zero rule is the one of
//! `pigeon-crypto`, not checked here.
//!
//! [`create_operator_key_file`] checks the same place, creates the file
//! exclusively with mode `0600` and writes the block to it, with no lock of the
//! data directory: its target lies outside that directory.

use std::io;
use std::path::{Path, PathBuf};

use crate::locked_memory::LockedBytes;

/// The length of the operator key file: 32 raw bytes, no header, no newline.
pub const OPERATOR_KEY_LEN: usize = 32;

/// Why an operator key file could not be read or created. Every message names
/// the path and the fix; none holds a byte of the key.
#[derive(Debug, thiserror::Error)]
pub enum OperatorKeyFileError {
    /// The path ends in `..` or is a root, so it names no file.
    #[error("operator key file {}: the path has no file name; name the file itself", .path.display())]
    NoName {
        /// The configured path.
        path: PathBuf,
    },
    /// The directory of the file does not exist or cannot be resolved.
    #[error("operator key file {}: its directory does not exist or cannot be resolved; create the directory first", .path.display())]
    ParentUnresolved {
        /// The configured path.
        path: PathBuf,
        /// Why the directory could not be resolved.
        source: io::Error,
    },
    /// The file does not exist.
    #[error("operator key file {} does not exist; create it with the host command `operator-key create`, or set --operator-key-file (PIGEON_OPERATOR_KEY_FILE) to the right path", .path.display())]
    Missing {
        /// The resolved path.
        path: PathBuf,
    },
    /// The final name is a symbolic link (also a dangling one).
    #[error("operator key file {} is a symbolic link; point --operator-key-file at the file itself", .path.display())]
    Symlink {
        /// The resolved path.
        path: PathBuf,
    },
    /// The file could not be opened, for a reason other than "does not exist".
    #[error("cannot open operator key file {}; check that the file and its directory belong to the node's user", .path.display())]
    Open {
        /// The resolved path.
        path: PathBuf,
        /// Why the open failed.
        source: io::Error,
    },
    /// The descriptor is not a regular file.
    #[error("operator key file {} is not a regular file; point --operator-key-file at a file made by `operator-key create`", .path.display())]
    NotRegular {
        /// The resolved path.
        path: PathBuf,
    },
    /// The file belongs to another user.
    #[error("operator key file {} is owned by uid {owner}, not by the node's user (uid {user}); run chown {user} {}", .path.display(), .path.display())]
    NotOwned {
        /// The resolved path.
        path: PathBuf,
        /// The owner of the file.
        owner: u32,
        /// The user the node runs as.
        user: u32,
    },
    /// The group or other users have a permission bit on the file.
    #[error("operator key file {} has mode {mode:04o}: its group or other users can access it; run chmod 600 {}", .path.display(), .path.display())]
    OpenToOthers {
        /// The resolved path.
        path: PathBuf,
        /// The permission bits of the file.
        mode: u32,
    },
    /// The file has more than one name.
    #[error("operator key file {} has {links} hard links: another user may keep a second name for it; make a new key file with `operator-key create`", .path.display())]
    HardLinked {
        /// The resolved path.
        path: PathBuf,
        /// The number of names of the file.
        links: u64,
    },
    /// The file is not exactly 32 bytes.
    #[error("operator key file {} is {len} bytes long, not {OPERATOR_KEY_LEN}; it is damaged: make a new key file with `operator-key create`", .path.display())]
    WrongLength {
        /// The resolved path.
        path: PathBuf,
        /// The length found (33 when the file is longer than the key).
        len: u64,
    },
    /// An ancestor of the file can be changed by a user other than root and the
    /// node's user.
    #[error(
        "operator key file {}: its ancestor {} (owner uid {owner}, mode {mode:04o}) can be changed by a user other than root and the node's user (uid {user}); keep the key file in a directory whose ancestors only root or uid {user} can write",
        .path.display(),
        .ancestor.display()
    )]
    UnsafeAncestor {
        /// The resolved path.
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
    /// An ancestor of the file could not be inspected.
    #[error("operator key file {}: an ancestor directory cannot be inspected; check that its directories exist and can be entered", .path.display())]
    AncestorUnreadable {
        /// The resolved path.
        path: PathBuf,
        /// Why the ancestor could not be inspected.
        source: io::Error,
    },
    /// The file lies inside the data directory.
    #[error("operator key file {} is inside the data directory {}; keep the key file outside it, on another mount or in a secret store", .path.display(), .data_dir.display())]
    InsideDataDir {
        /// The resolved path.
        path: PathBuf,
        /// The data directory as configured.
        data_dir: PathBuf,
    },
    /// The data directory could not be compared with the ancestors of the file.
    #[error("operator key file {}: the data directory {} cannot be resolved or inspected, so the file cannot be shown to lie outside it; check the data directory setting", .path.display(), .data_dir.display())]
    DataDirUnresolved {
        /// The resolved path.
        path: PathBuf,
        /// The data directory as configured.
        data_dir: PathBuf,
        /// Why the comparison failed.
        source: io::Error,
    },
    /// The file could not be read.
    #[error("cannot read operator key file {}; check the disk and the file", .path.display())]
    Read {
        /// The resolved path.
        path: PathBuf,
        /// Why the read failed.
        source: io::Error,
    },
    /// The path of a new key file is taken (a file, or a link, also a dangling one).
    #[error("operator key file {} already exists; the host command never replaces a key file: choose another path, or remove the old file yourself after you made sure no sealed file needs it", .path.display())]
    Exists {
        /// The resolved path.
        path: PathBuf,
    },
    /// The new key file could not be created or written.
    #[error("cannot create operator key file {}; check the disk and that its directory can be written", .path.display())]
    Create {
        /// The resolved path.
        path: PathBuf,
        /// Why the create or the write failed.
        source: io::Error,
    },
    /// This target has no operator key file, so the node does not start on it.
    #[error("operator key file {}: operator key files are handled only on Linux; run the node on Linux (spec section 4.1)", .path.display())]
    Unsupported {
        /// The configured path.
        path: PathBuf,
    },
}

/// Reads the operator key file at `key_path` (the setting of the node) into a
/// locked block, after the checks of the module documentation; `data_dir_path`
/// is the data directory the file must lie outside of.
///
/// # Errors
///
/// [`OperatorKeyFileError`]: the file is missing, a link, not regular, not the
/// node user's, open to the group or others, with a second name, not 32 bytes,
/// below an unsafe ancestor or inside the data directory, or cannot be read;
/// [`OperatorKeyFileError::Unsupported`] off Linux.
pub fn read_operator_key(
    key_path: &Path,
    data_dir_path: &Path,
) -> Result<LockedBytes<OPERATOR_KEY_LEN>, OperatorKeyFileError> {
    #[cfg(target_os = "linux")]
    {
        linux::read_as(
            key_path,
            data_dir_path,
            crate::data_dir::linux::effective_user(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = data_dir_path;
        Err(OperatorKeyFileError::Unsupported {
            path: key_path.to_owned(),
        })
    }
}

/// Creates the operator key file at `path` from `key`, for the host command: the
/// place is checked as for the read (the parent chain, and outside the data
/// directory `data_dir_path`), the create is exclusive (`O_CREAT | O_EXCL`) with
/// mode `0600`, the block is written, and the file and its directory are
/// synced. An existing file or a link at `path`, also a dangling one, is
/// refused and nothing is created through it. A write that fails removes the
/// new file. Takes no lock of the data directory.
///
/// # Errors
///
/// [`OperatorKeyFileError`]: the place is refused, the path is taken
/// ([`OperatorKeyFileError::Exists`]) or the create or write failed;
/// [`OperatorKeyFileError::Unsupported`] off Linux.
pub fn create_operator_key_file(
    path: &Path,
    data_dir_path: &Path,
    key: &LockedBytes<OPERATOR_KEY_LEN>,
) -> Result<(), OperatorKeyFileError> {
    #[cfg(target_os = "linux")]
    {
        linux::create_as(
            path,
            data_dir_path,
            key,
            crate::data_dir::linux::effective_user(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (data_dir_path, key);
        Err(OperatorKeyFileError::Unsupported {
            path: path.to_owned(),
        })
    }
}

#[cfg(target_os = "linux")]
mod linux;
