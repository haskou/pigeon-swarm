// SPDX-License-Identifier: AGPL-3.0-only
//! The reader of a sealed node key file (ADR 0031 section 5.3 rules 4 and 6)
//! and the create that tells a lost race from an absent file.
//!
//! [`read_sealed_node_file`] takes the held [`DataDirLock`] and a
//! [`NodeKeyFile`], builds the path from the lock and the closed file name,
//! opens it through the purpose open of `pigeon_fsio::key_file` (never through
//! a final link, never blocking) and judges the open descriptor: a regular file
//! of the node's user, no group or other bit, one hard link, and reads at most
//! [`SEALED_FILE_READ_CAP`] bytes. The answer is `None` only for a name that is
//! not there (`ENOENT`); a link (also a dangling one), `ENOTDIR`, `EACCES` and
//! every other failure is an error, never "absent". The bytes are sealed, so
//! the read buffer is an ordinary `Vec`. [`read_node_proof`] reads the clear proof
//! file the same way with its own cap: the descriptor checks are the same.

use std::io;
use std::path::{Path, PathBuf};

use crate::data_dir::DataDirLock;

use super::node_key::{NewNodeKey, NodeKeyFile, create_node_key_file};

/// How many bytes the reader takes from a sealed file: 63 plus the longest
/// network id (255) is the longest valid file, one more byte shows a trailing
/// byte, and the opener refuses any length but `63 + n` (ADR 0031 section 5.2).
pub const SEALED_FILE_READ_CAP: usize = 319;

/// Why a sealed node key file could not be read.
#[derive(Debug, thiserror::Error)]
pub enum SealedFileError {
    /// The file name is a symbolic link (also a dangling one).
    #[error("node key file {} is a symbolic link; a node key file is a plain file: remove the link and restore the file from a backup", .path.display())]
    Symlink {
        /// The file.
        path: PathBuf,
    },
    /// The file could not be opened, for a reason other than "does not exist".
    #[error("cannot open node key file {}; check that the data directory and the file belong to the node's user", .path.display())]
    Open {
        /// The file.
        path: PathBuf,
        /// Why the open failed.
        source: io::Error,
    },
    /// The descriptor is not a regular file.
    #[error("node key file {} is not a regular file; remove it and restore the file from a backup", .path.display())]
    NotRegular {
        /// The file.
        path: PathBuf,
    },
    /// The file belongs to another user.
    #[error("node key file {} is owned by uid {owner}, not by the node's user (uid {user}); another user may have planted it: remove it and restore it from a backup", .path.display())]
    NotOwned {
        /// The file.
        path: PathBuf,
        /// The owner of the file.
        owner: u32,
        /// The user the node runs as.
        user: u32,
    },
    /// The group or other users have a permission bit on the file.
    #[error("node key file {} has mode {mode:04o}: its group or other users can access it; run chmod 600 {}", .path.display(), .path.display())]
    OpenToOthers {
        /// The file.
        path: PathBuf,
        /// The permission bits of the file.
        mode: u32,
    },
    /// The file has more than one name.
    #[error("node key file {} has {links} hard links: another user may keep a second name for it; remove the other names or restore the file from a backup", .path.display())]
    HardLinked {
        /// The file.
        path: PathBuf,
        /// The number of names of the file.
        links: u64,
    },
    /// The file could not be read.
    #[error("cannot read node key file {}; check the disk and the file", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why the read failed.
        source: io::Error,
    },
    /// This target has no node key files, so the node does not start on it.
    #[error("node key file {}: node key files are read only on Linux; run the node on Linux (spec section 4.1)", .path.display())]
    Unsupported {
        /// The file.
        path: PathBuf,
    },
}

/// Reads the sealed node key file `file` of the locked data directory: `None`
/// when the name is not there, the sealed bytes otherwise (see the module
/// documentation for the checks).
///
/// # Errors
///
/// [`SealedFileError`]: a link, a file that is not regular, not the node
/// user's, open to the group or others or with a second name, any open or read
/// failure but `ENOENT`, and
/// [`SealedFileError::Unsupported`] off Linux.
pub fn read_sealed_node_file(
    lock: &DataDirLock,
    file: &NodeKeyFile,
) -> Result<Option<Vec<u8>>, SealedFileError> {
    let path = lock.file_path(file.file_name());
    #[cfg(target_os = "linux")]
    {
        read_capped_as(
            &path,
            crate::place_check::effective_user(),
            SEALED_FILE_READ_CAP,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(SealedFileError::Unsupported { path })
    }
}

/// Reads the proof file `node-proof.public.v1` of the locked data directory:
/// `None` when the name is not there, at most 10 bytes otherwise. The file is
/// judged like a sealed file (a link, a file that is not regular, not the node
/// user's, open to the group or others or with a second name is an error); a
/// proof file longer than 9 bytes comes back as its first 10, so the caller sees
/// the wrong length without the file being read whole.
///
/// # Errors
///
/// [`SealedFileError`], as for [`read_sealed_node_file`].
pub fn read_node_proof(lock: &DataDirLock) -> Result<Option<Vec<u8>>, SealedFileError> {
    let path = lock.proof_path();
    #[cfg(target_os = "linux")]
    {
        // The 9 bytes of the proof and one more, so a longer file is seen as
        // longer and never read whole (ADR 0034 section 2.4 item 1).
        const NODE_PROOF_READ_CAP: usize = super::node_key::PROOF_LEN + 1;
        read_capped_as(
            &path,
            crate::place_check::effective_user(),
            NODE_PROOF_READ_CAP,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(SealedFileError::Unsupported { path })
    }
}

/// The read of [`read_sealed_node_file`] on a path; `user` is a parameter so the
/// tests reach the owner half of the rule as a user that is not root.
#[cfg(all(target_os = "linux", test))]
fn read_sealed_as(path: &Path, user: u32) -> Result<Option<Vec<u8>>, SealedFileError> {
    read_capped_as(path, user, SEALED_FILE_READ_CAP)
}

/// The descriptor checks (on macOS with the extended ACL of the descriptor)
/// and the capped read of a node key file.
#[cfg(target_os = "linux")]
fn read_capped_as(path: &Path, user: u32, cap: usize) -> Result<Option<Vec<u8>>, SealedFileError> {
    use super::descriptor::{OpenFailure, classify_open_error, judge_opened};
    use super::refusal_error::refusal_error;
    use pigeon_fsio::key_file::open_no_follow;

    let owned = |path: &Path| path.to_owned();
    let mut opened = match open_no_follow(path) {
        Ok(opened) => opened,
        Err(error) => {
            return match classify_open_error(&error) {
                OpenFailure::Missing => Ok(None),
                OpenFailure::Link => Err(SealedFileError::Symlink { path: owned(path) }),
                OpenFailure::Other => Err(SealedFileError::Open {
                    path: owned(path),
                    source: error,
                }),
            };
        }
    };
    let read_error = |source| SealedFileError::Read {
        path: owned(path),
        source,
    };
    let facts = opened.facts().map_err(read_error)?;
    judge_opened(&opened, &facts, user).map_err(|refusal| refusal_error(path, user, refusal))?;
    let bytes = opened.read_at_most(cap).map_err(read_error)?;
    Ok(Some(bytes))
}

/// What [`create_node_key_or_read`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum CreatedOrRead {
    /// This call created the file.
    Created,
    /// The file was there already (a lost race): its sealed bytes, read once.
    Existing(Vec<u8>),
}

/// Why [`create_node_key_or_read`] failed.
#[derive(Debug, thiserror::Error)]
pub enum CreateNodeKeyError {
    /// The create failed for a reason other than the file existing.
    #[error("cannot create node key file {}; check the disk and the data directory", .path.display())]
    Create {
        /// The file.
        path: PathBuf,
        /// Why the create failed.
        source: io::Error,
    },
    /// The file existed, but the read that follows could not use it.
    #[error(transparent)]
    Read(#[from] SealedFileError),
    /// The file existed at the create and was absent at the read that followed.
    #[error("node key file {} existed and then vanished; another process changes the data directory: stop it and start again", .path.display())]
    Vanished {
        /// The file.
        path: PathBuf,
    },
}

/// Creates the sealed file of `key` with `sealed_bytes` exclusively, under the
/// lock; when the file is there already, reads it again once and answers what
/// is there. Absent again at that read is an error, never a loop (ADR 0031
/// section 5.3 rule 5).
///
/// # Errors
///
/// [`CreateNodeKeyError`].
pub fn create_node_key_or_read(
    lock: &mut DataDirLock,
    key: &NewNodeKey,
    sealed_bytes: &[u8],
) -> Result<CreatedOrRead, CreateNodeKeyError> {
    let path = lock.file_path(key.file().file_name());
    let created = create_node_key_file(lock.create_target(key), sealed_bytes);
    after_create(&path, created, || read_sealed_node_file(lock, &key.file()))
}

/// The decision after a create: a created file is done, an existing file is read
/// once (`read_again`), and any other failure is the create's.
fn after_create(
    path: &Path,
    created: io::Result<()>,
    read_again: impl FnOnce() -> Result<Option<Vec<u8>>, SealedFileError>,
) -> Result<CreatedOrRead, CreateNodeKeyError> {
    match created {
        Ok(()) => Ok(CreatedOrRead::Created),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => match read_again()? {
            Some(bytes) => Ok(CreatedOrRead::Existing(bytes)),
            None => Err(CreateNodeKeyError::Vanished {
                path: path.to_owned(),
            }),
        },
        Err(source) => Err(CreateNodeKeyError::Create {
            path: path.to_owned(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests;
