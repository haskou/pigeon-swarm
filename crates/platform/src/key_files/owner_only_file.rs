// SPDX-License-Identifier: AGPL-3.0-only
//! A small owner-only file that an operator hands to a command or takes from
//! it, and that holds a bearer secret (a public invitation with its admission
//! token): the read that judges the open descriptor and the exclusive create.
//!
//! [`read_owner_only_bounded`] opens without following a final link, judges the
//! descriptor with the judge of the node key files (a regular file of the
//! process user, no group or other bit, one name), refuses a length over the
//! cap from `fstat` before it reads a byte, and reads into a buffer that is
//! wiped on drop. [`create_owner_only_file`] creates the file exclusively with
//! mode `0600` and never replaces one. Off Linux both answer `Unsupported`.

use std::io;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
use pigeon_fsio::{key_file::open_no_follow, owner_only};

#[cfg(target_os = "linux")]
use super::descriptor::{OpenFailure, classify_open_error, judge_descriptor};
#[cfg(target_os = "linux")]
use super::refusal_error::refusal_error;

/// Why a file could not be read by [`read_owner_only_bounded`]. Every message
/// names the path and the fix; none holds a byte of the file.
#[derive(Debug, thiserror::Error)]
pub enum OwnerOnlyReadError {
    /// The file does not exist.
    #[error("{} does not exist", .path.display())]
    Missing {
        /// The path as given.
        path: PathBuf,
    },
    /// The final name is a symbolic link (also a dangling one).
    #[error("{} is a symbolic link; name the file itself", .path.display())]
    Symlink {
        /// The path as given.
        path: PathBuf,
    },
    /// The file could not be opened, for a reason other than "does not exist".
    #[error("cannot open {}; check that the file and its directory belong to your user", .path.display())]
    Open {
        /// The path as given.
        path: PathBuf,
        /// Why the open failed.
        source: io::Error,
    },
    /// The descriptor is not a regular file.
    #[error("{} is not a regular file", .path.display())]
    NotRegular {
        /// The path as given.
        path: PathBuf,
    },
    /// The file belongs to another user.
    #[error("{} is owned by uid {owner}, not by your user (uid {user}); run chown {user} {}", .path.display(), .path.display())]
    NotOwned {
        /// The path as given.
        path: PathBuf,
        /// The owner of the file.
        owner: u32,
        /// The user the process runs as.
        user: u32,
    },
    /// The group or other users have a permission bit on the file.
    #[error("{} has mode {mode:04o}: its group or other users can access it; run chmod 600 {}", .path.display(), .path.display())]
    OpenToOthers {
        /// The path as given.
        path: PathBuf,
        /// The permission bits of the file.
        mode: u32,
    },
    /// The file has more than one name.
    #[error("{} has {links} hard links: another user may keep a second name for it", .path.display())]
    HardLinked {
        /// The path as given.
        path: PathBuf,
        /// The number of names of the file.
        links: u64,
    },
    /// The file is longer than the cap, or grew past its length while it was
    /// read; no byte past the cap was read.
    #[error("{} is longer than the {cap} bytes that are read from it", .path.display())]
    TooLarge {
        /// The path as given.
        path: PathBuf,
        /// The cap of the caller.
        cap: usize,
    },
    /// The file could not be read.
    #[error("cannot read {}; check the disk and the file", .path.display())]
    Read {
        /// The path as given.
        path: PathBuf,
        /// Why the read failed.
        source: io::Error,
    },
    /// This target reads no owner-only files.
    #[error("{}: owner-only files are handled only on Linux", .path.display())]
    Unsupported {
        /// The path as given.
        path: PathBuf,
    },
}

/// Why a file could not be made by [`create_owner_only_file`].
#[derive(Debug, thiserror::Error)]
pub enum OwnerOnlyCreateError {
    /// The path is taken (a file, or a link, also a dangling one): nothing was
    /// created or replaced.
    #[error("{} already exists; choose another path", .path.display())]
    Exists {
        /// The path as given.
        path: PathBuf,
    },
    /// The file could not be created or written; none is left at the path.
    #[error("cannot create {}; check the disk and that its directory can be written", .path.display())]
    Create {
        /// The path as given.
        path: PathBuf,
        /// Why the create or the write failed.
        source: io::Error,
    },
    /// This target makes no owner-only files.
    #[error("{}: owner-only files are handled only on Linux", .path.display())]
    Unsupported {
        /// The path as given.
        path: PathBuf,
    },
}

/// Reads the whole file at `path`, at most `cap` bytes, into a buffer that is
/// wiped on drop.
///
/// The checks of the module documentation come before the first byte is read:
/// a file longer than `cap` is refused from its length alone.
///
/// # Errors
///
/// [`OwnerOnlyReadError`]: the file is missing, a link, not regular, another
/// user's, open to the group or others, hard-linked or longer than `cap`, or it
/// cannot be opened or read; [`OwnerOnlyReadError::Unsupported`] off Linux.
pub fn read_owner_only_bounded(
    path: &Path,
    cap: usize,
) -> Result<Zeroizing<Vec<u8>>, OwnerOnlyReadError> {
    #[cfg(target_os = "linux")]
    {
        read_as(path, cap, crate::place_check::effective_user())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cap;
        Err(OwnerOnlyReadError::Unsupported {
            path: path.to_owned(),
        })
    }
}

/// Creates `path` exclusively (`O_CREAT | O_EXCL`, so no final link is
/// followed) with mode `0600`, writes `bytes` and syncs the file and its
/// directory. An existing file or link is never touched; a write that fails
/// removes the new file.
///
/// # Errors
///
/// [`OwnerOnlyCreateError::Exists`] when the path is taken,
/// [`OwnerOnlyCreateError::Create`] for any other failure;
/// [`OwnerOnlyCreateError::Unsupported`] off Linux.
pub fn create_owner_only_file(path: &Path, bytes: &[u8]) -> Result<(), OwnerOnlyCreateError> {
    #[cfg(target_os = "linux")]
    {
        let create_error = |source: io::Error| OwnerOnlyCreateError::Create {
            path: path.to_owned(),
            source,
        };
        let new_file = owner_only::create_new(path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                OwnerOnlyCreateError::Exists {
                    path: path.to_owned(),
                }
            } else {
                create_error(error)
            }
        })?;
        new_file.write_sync_and_keep(bytes).map_err(create_error)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bytes;
        Err(OwnerOnlyCreateError::Unsupported {
            path: path.to_owned(),
        })
    }
}

/// The read of [`read_owner_only_bounded`] for the user `user`, a parameter so
/// that a test reaches the owner half of the rule as a user that is not root.
#[cfg(target_os = "linux")]
fn read_as(path: &Path, cap: usize, user: u32) -> Result<Zeroizing<Vec<u8>>, OwnerOnlyReadError> {
    let read_error = |source| OwnerOnlyReadError::Read {
        path: path.to_owned(),
        source,
    };
    let mut opened = open_no_follow(path).map_err(|error| open_error(path, error))?;
    let facts = opened.facts().map_err(read_error)?;
    judge_descriptor(&facts, user).map_err(|refusal| refusal_error(path, user, refusal))?;
    let too_large = || OwnerOnlyReadError::TooLarge {
        path: path.to_owned(),
        cap,
    };
    let length = usize::try_from(facts.len)
        .ok()
        .filter(|length| *length <= cap)
        .ok_or_else(too_large)?;
    // The length is judged and allocated once, so the bytes go from the file
    // into the one wiped buffer and a growing vector never copies them.
    let mut buffer = Zeroizing::new(vec![0_u8; length]);
    opened.read_exact_into(&mut buffer).map_err(read_error)?;
    if opened.read_one_more().map_err(read_error)? {
        return Err(too_large());
    }
    Ok(buffer)
}

#[cfg(target_os = "linux")]
fn open_error(path: &Path, error: io::Error) -> OwnerOnlyReadError {
    let path = path.to_owned();
    match classify_open_error(&error) {
        OpenFailure::Missing => OwnerOnlyReadError::Missing { path },
        OpenFailure::Link => OwnerOnlyReadError::Symlink { path },
        OpenFailure::Other => OwnerOnlyReadError::Open {
            path,
            source: error,
        },
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
