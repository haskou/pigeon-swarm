// SPDX-License-Identifier: AGPL-3.0-only
//! The file calls of a data directory (spec section 4.1; unix): the data
//! directory of the node and the profile folder of the desktop client. Its
//! create with mode `0700`, its open without following a link, and
//! the mode `0700` set again through the open descriptor on the directory this
//! call created, so a `umask` cannot leave it narrower or wider.
//!
//! [`create_private_dir`] mints a [`CreatedDir`] only when it created the
//! directory, and the token holds the descriptor it opened right after the
//! create; [`restrict_created_dir`] spends it and sets the mode on that
//! descriptor only, so the mode is set once, never on a directory that was
//! already there and never on a descriptor the caller opened (ADR 0004 section
//! 13.3, "The file and clock leaf crate").

use std::fmt;
use std::fs::DirBuilder;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags, fchmod, open};

use crate::owner_only::rustix_mode;

/// The mode a missing data directory is created with, and set to on the open
/// descriptor right after the create (a `umask` of `0277` would leave `0500`).
const DATA_DIR_MODE: u32 = 0o700;

/// How the data directory is opened: as a directory (so a file of any mode
/// answers `ENOTDIR` before the permission check, and the open of a file nobody
/// can read is a refusal and not an I/O error), never through a final link, and
/// not inherited by a child process. Built with `union`, not `|`, so no operator
/// stands here to be swapped for another that gives the same value.
const OPEN_DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The proof that [`create_private_dir`] created the directory, holding the
/// descriptor it opened right after the create: the one argument that lets
/// [`restrict_created_dir`] set its mode.
///
/// Only [`create_private_dir`] makes one; no `Clone`, `Default` or struct
/// literal.
#[must_use]
pub struct CreatedDir {
    /// The created directory, opened as [`open_dir_nofollow`] opens it.
    leaf: OwnedFd,
}

/// Shows no path: the path names the data of the node.
impl fmt::Debug for CreatedDir {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("CreatedDir").finish_non_exhaustive()
    }
}

/// Creates the directory `path` with mode `0700` (its parent must exist) and
/// opens it: `Some` with the open directory when this call created it, `None`
/// when something is there already, which is never touched.
///
/// # Errors
///
/// Any failure of the create but [`io::ErrorKind::AlreadyExists`], and any
/// failure of the open that follows a create.
pub fn create_private_dir(path: &Path) -> io::Result<Option<CreatedDir>> {
    match DirBuilder::new().mode(DATA_DIR_MODE).create(path) {
        Ok(()) => Ok(Some(CreatedDir {
            leaf: open_dir_nofollow(path)?,
        })),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(error),
    }
}

/// Opens the directory `path` read-only, as a directory, never through a final
/// link, and not inherited by a child process.
///
/// # Errors
///
/// The open failed; the error keeps the operating-system error number
/// (`ENOENT`, `ENOTDIR` for a file or a link, `ELOOP`, ...).
pub fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    Ok(open(path, OPEN_DIR_FLAGS, Mode::empty())?)
}

/// Sets mode `0700` on the directory that the create of `created` opened, and
/// returns its descriptor; spending the token makes the set happen once.
///
/// # Errors
///
/// The mode cannot be changed.
pub fn restrict_created_dir(created: CreatedDir) -> io::Result<OwnedFd> {
    let CreatedDir { leaf } = created;
    fchmod(&leaf, rustix_mode(DATA_DIR_MODE))?;
    Ok(leaf)
}
