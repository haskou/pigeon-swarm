// SPDX-License-Identifier: AGPL-3.0-only
//! The Linux half of [`super`]: the place checks, the read and the create.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use pigeon_fsio::key_file::{OpenedKeyFile, open_no_follow};
use pigeon_fsio::owner_only;

use super::{OPERATOR_KEY_LEN, OperatorKeyFileError};
use crate::data_dir::linux::{
    AncestorRefusal, ResolveRefusal, check_ancestors, resolve_with_canonical_parent,
};
use crate::key_files::descriptor::{
    DescriptorRefusal, OpenFailure, classify_open_error, judge_descriptor,
};
use crate::locked_memory::LockedBytes;

/// The canonical parent of `key_path` joined with its final name.
fn resolve_key_path(key_path: &Path) -> Result<PathBuf, OperatorKeyFileError> {
    resolve_with_canonical_parent(key_path).map_err(|refusal| match refusal {
        ResolveRefusal::NoName => OperatorKeyFileError::NoName {
            path: key_path.to_owned(),
        },
        ResolveRefusal::ParentUnresolved(source) => OperatorKeyFileError::ParentUnresolved {
            path: key_path.to_owned(),
            source,
        },
    })
}

/// The device and inode of the directory or file at `path`, links followed.
fn identity_of(path: &Path) -> io::Result<(u64, u64)> {
    let metadata = fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Rule 2 (ADR 0031 section 5.1): no ancestor of `resolved` is the data
/// directory. The data directory is resolved with every link followed and is
/// compared by device and inode, so a spelling, a link or a bind mount of it
/// does not hide a key file inside it, and a sibling whose name starts with the
/// data directory's name is not inside. A data directory that is not there
/// holds nothing; any other failure refuses.
fn require_outside_data_dir(
    resolved: &Path,
    data_dir_path: &Path,
) -> Result<(), OperatorKeyFileError> {
    let unresolved = |source| OperatorKeyFileError::DataDirUnresolved {
        path: resolved.to_owned(),
        data_dir: data_dir_path.to_owned(),
        source,
    };
    let data_dir = match fs::canonicalize(data_dir_path) {
        Ok(data_dir) => data_dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(unresolved(error)),
    };
    let data_dir_identity = identity_of(&data_dir).map_err(unresolved)?;
    for ancestor in resolved.ancestors().skip(1) {
        if identity_of(ancestor).map_err(unresolved)? == data_dir_identity {
            return Err(OperatorKeyFileError::InsideDataDir {
                path: resolved.to_owned(),
                data_dir: data_dir_path.to_owned(),
            });
        }
    }
    Ok(())
}

/// The place checks that a read and a create share: the parent chain by the
/// rule of the data directory, then rule 2.
fn vet_place(resolved: &Path, data_dir_path: &Path, user: u32) -> Result<(), OperatorKeyFileError> {
    check_ancestors(resolved, user).map_err(|refusal| match refusal {
        AncestorRefusal::Unreadable(source) => OperatorKeyFileError::AncestorUnreadable {
            path: resolved.to_owned(),
            source,
        },
        AncestorRefusal::Unsafe {
            ancestor,
            owner,
            mode,
        } => OperatorKeyFileError::UnsafeAncestor {
            path: resolved.to_owned(),
            ancestor,
            owner,
            mode,
            user,
        },
    })?;
    require_outside_data_dir(resolved, data_dir_path)
}

fn open_error(resolved: &Path, error: io::Error) -> OperatorKeyFileError {
    let path = resolved.to_owned();
    match classify_open_error(&error) {
        OpenFailure::Missing => OperatorKeyFileError::Missing { path },
        OpenFailure::Link => OperatorKeyFileError::Symlink { path },
        OpenFailure::Other => OperatorKeyFileError::Open {
            path,
            source: error,
        },
    }
}

/// Judges the open descriptor: the shared judge, then the exact length.
fn judge_opened(
    resolved: &Path,
    opened: &OpenedKeyFile,
    user: u32,
) -> Result<(), OperatorKeyFileError> {
    let path = resolved.to_owned();
    let facts = opened
        .facts()
        .map_err(|source| OperatorKeyFileError::Read {
            path: path.clone(),
            source,
        })?;
    judge_descriptor(&facts, user).map_err(|refusal| match refusal {
        DescriptorRefusal::NotRegular => OperatorKeyFileError::NotRegular { path: path.clone() },
        DescriptorRefusal::NotOwned { owner } => OperatorKeyFileError::NotOwned {
            path: path.clone(),
            owner,
            user,
        },
        DescriptorRefusal::OpenToOthers { mode } => OperatorKeyFileError::OpenToOthers {
            path: path.clone(),
            mode,
        },
        DescriptorRefusal::HardLinked { links } => OperatorKeyFileError::HardLinked {
            path: path.clone(),
            links,
        },
    })?;
    if facts.len != OPERATOR_KEY_LEN as u64 {
        return Err(OperatorKeyFileError::WrongLength {
            path,
            len: facts.len,
        });
    }
    Ok(())
}

/// The read of [`super::read_operator_key`]; `user` is a parameter so the tests
/// reach the owner halves of the rules as a user that is not root.
pub(super) fn read_as(
    key_path: &Path,
    data_dir_path: &Path,
    user: u32,
) -> Result<LockedBytes<OPERATOR_KEY_LEN>, OperatorKeyFileError> {
    let resolved = resolve_key_path(key_path)?;
    let mut opened = open_no_follow(&resolved).map_err(|error| open_error(&resolved, error))?;
    judge_opened(&resolved, &opened, user)?;
    vet_place(&resolved, data_dir_path, user)?;
    read_block(&resolved, &mut opened)
}

/// Reads the 32 bytes of the judged file straight into a locked block and
/// refuses a 33rd byte (a file that grew after its length was judged).
fn read_block(
    resolved: &Path,
    opened: &mut OpenedKeyFile,
) -> Result<LockedBytes<OPERATOR_KEY_LEN>, OperatorKeyFileError> {
    let read_error = |source| OperatorKeyFileError::Read {
        path: resolved.to_owned(),
        source,
    };
    // The 32 bytes go from the file into the locked block and nowhere else.
    let mut block = LockedBytes::<OPERATOR_KEY_LEN>::zeroed();
    opened
        .read_exact_into(block.bytes_mut())
        .map_err(read_error)?;
    if opened.read_one_more().map_err(read_error)? {
        return Err(OperatorKeyFileError::WrongLength {
            path: resolved.to_owned(),
            len: OPERATOR_KEY_LEN as u64 + 1,
        });
    }
    Ok(block)
}

/// The create of [`super::create_operator_key_file`], with `user` as in
/// [`read_as`].
pub(super) fn create_as(
    path: &Path,
    data_dir_path: &Path,
    key: &LockedBytes<OPERATOR_KEY_LEN>,
    user: u32,
) -> Result<(), OperatorKeyFileError> {
    let resolved = resolve_key_path(path)?;
    vet_place(&resolved, data_dir_path, user)?;
    let new_file = owner_only::create_new(&resolved).map_err(|error| {
        let path = resolved.clone();
        if error.kind() == io::ErrorKind::AlreadyExists {
            OperatorKeyFileError::Exists { path }
        } else {
            OperatorKeyFileError::Create {
                path,
                source: error,
            }
        }
    })?;
    new_file
        .write_sync_and_keep(key.bytes())
        .map_err(|source| OperatorKeyFileError::Create {
            path: resolved,
            source,
        })
}

#[cfg(test)]
mod tests;
