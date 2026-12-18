// SPDX-License-Identifier: AGPL-3.0-only
//! The unix half of [`super`], one body for Linux and macOS: the walk of the
//! ancestors, the open and the judgement of the directory, and the check of
//! its entries. The judges are pure functions over plain values (user id, mode,
//! type), so a test reaches each half of each rule without a second user on the
//! machine. On macOS, where an extended ACL allow entry grants access whatever
//! the mode says, their callers also judge the ACL of the directory on its
//! descriptor and of each ancestor and entry by a path that is never followed
//! (module `owner_only`); on Linux the mode bits carry every grant.

use std::{
    fs,
    os::{fd::OwnedFd, unix::fs::MetadataExt as _},
    path::{Path, PathBuf},
};

use pigeon_fsio::data_dir::{
    CreatedDir, create_private_dir, open_dir_nofollow, restrict_created_dir,
};
use rustix::{
    fs::{AtFlags, Dir, FileType, Stat, fstat, statat},
    io::Errno,
    process::geteuid,
};

use super::{DataDir, DataDirError};

/// The permission bits that the group and others must not have on the data
/// directory: the same owner-only rule as the key files (`key_files`), and
/// reading or entering it would leak the metadata of the mailboxes.
const LEAF_FORBIDDEN_BITS: u32 = 0o077;
/// The permission bits that let the group or others change an ancestor.
const ANCESTOR_WRITE_BITS: u32 = 0o022;
/// The sticky bit: in such a directory (`/tmp`) a user can only rename or
/// remove what they own, so a data directory below it cannot be swapped.
const STICKY_BIT: u32 = 0o1000;
/// The bits of `st_mode` that are permission, set-id and sticky bits (not the
/// file type): what an error message prints.
const PERMISSION_BITS: u32 = 0o7777;
/// The user id of root, a trusted owner of ancestors and entries.
const ROOT_USER: u32 = 0;

/// The user this process runs as: the node, or the desktop client.
pub(crate) fn effective_user() -> u32 {
    geteuid().as_raw()
}

/// The work of `prepare` and `check`: `user` is a parameter so the tests reach
/// the owner halves of the rules as a user that is not root.
pub(super) fn prepare_as(path: &Path, create: bool, user: u32) -> Result<DataDir, DataDirError> {
    let (resolved, leaf) = open_judged_leaf(path, create, user)?;
    require_entries_of_trusted_owners(path, &resolved, &leaf, user)?;
    Ok(DataDir { path: resolved })
}

/// The part of `prepare` and `check` that comes before the lock: the
/// ancestors, the creation of a missing directory (`create`) and the judgement
/// of the directory on its descriptor. Returns the resolved path and the open
/// directory.
pub(super) fn open_judged_leaf(
    path: &Path,
    create: bool,
    user: u32,
) -> Result<(PathBuf, OwnedFd), DataDirError> {
    let resolved = resolve_with_canonical_parent(path).map_err(|refusal| match refusal {
        ResolveRefusal::NoName => DataDirError::NoName {
            path: path.to_owned(),
        },
        ResolveRefusal::ParentUnresolved(source) => DataDirError::ParentMissing {
            path: path.to_owned(),
            source,
        },
    })?;
    require_safe_ancestors(path, &resolved, user)?;
    // Everything below uses the resolved path: a link in the configured parent
    // is followed once, here.
    let created = if create {
        create_leaf(path, &resolved)?
    } else {
        None
    };
    let leaf = match created {
        // Mode 0700 again through the descriptor of the create: a `umask` of
        // `0277` would have left `0500`.
        Some(created) => restrict_created_dir(created).map_err(|source| DataDirError::Create {
            path: path.to_owned(),
            source,
        })?,
        None => open_leaf(path, &resolved)?,
    };
    judge_open_leaf(path, &leaf, user)?;
    Ok((resolved, leaf))
}

/// Why a path could not be resolved to its canonical parent and final name.
pub(crate) enum ResolveRefusal {
    /// The path ends in `..` or is a root.
    NoName,
    /// The parent does not exist or cannot be resolved.
    ParentUnresolved(std::io::Error),
}

/// The canonical form of the parent joined with the final name; an empty
/// parent (`data`) is the working directory. The one resolution of a path that
/// the data directory and the key files share: a link of the parent is
/// followed once, the final name is kept as written.
pub(crate) fn resolve_with_canonical_parent(path: &Path) -> Result<PathBuf, ResolveRefusal> {
    let leaf_name = path.file_name().ok_or(ResolveRefusal::NoName)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent).map_err(ResolveRefusal::ParentUnresolved)?;
    Ok(parent.join(leaf_name))
}

/// Why `check_ancestors` refused.
pub(crate) enum AncestorRefusal {
    /// An ancestor could not be inspected.
    Unreadable(std::io::Error),
    /// An ancestor can be changed by a user other than root and `user`.
    Unsafe {
        ancestor: PathBuf,
        owner: u32,
        mode: u32,
    },
    /// On macOS: an ancestor has an extended ACL that grants access or cannot
    /// be read.
    #[cfg(target_os = "macos")]
    ExtendedAcl { ancestor: PathBuf },
}

/// Walks `/` down to the parent of `resolved` with `lstat` and refuses the
/// first ancestor that `judge_ancestor` refuses. A safe ancestor can only be
/// changed by root or the node's user, so each answer stands against another
/// local user. The one implementation of the parent-chain rule: the data
/// directory and the operator key file both call it.
pub(crate) fn check_ancestors(resolved: &Path, user: u32) -> Result<(), AncestorRefusal> {
    let Some(parent) = resolved.parent() else {
        return Ok(());
    };
    let mut ancestors: Vec<&Path> = parent.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        let metadata = fs::symlink_metadata(ancestor).map_err(AncestorRefusal::Unreadable)?;
        if !judge_ancestor(metadata.uid(), metadata.mode(), user) {
            return Err(AncestorRefusal::Unsafe {
                ancestor: ancestor.to_owned(),
                owner: metadata.uid(),
                mode: metadata.mode() & PERMISSION_BITS,
            });
        }
        #[cfg(target_os = "macos")]
        crate::owner_only::judge_path_no_follow(ancestor).map_err(|_refusal| {
            AncestorRefusal::ExtendedAcl {
                ancestor: ancestor.to_owned(),
            }
        })?;
    }
    Ok(())
}

/// [`check_ancestors`] with the errors of the data directory.
fn require_safe_ancestors(path: &Path, resolved: &Path, user: u32) -> Result<(), DataDirError> {
    check_ancestors(resolved, user).map_err(|refusal| match refusal {
        AncestorRefusal::Unreadable(source) => DataDirError::ParentMissing {
            path: path.to_owned(),
            source,
        },
        AncestorRefusal::Unsafe {
            ancestor,
            owner,
            mode,
        } => DataDirError::UnsafeAncestor {
            path: path.to_owned(),
            ancestor,
            owner,
            mode,
            user,
        },
        #[cfg(target_os = "macos")]
        AncestorRefusal::ExtendedAcl { ancestor } => DataDirError::ExtendedAcl {
            path: path.to_owned(),
            object: ancestor,
        },
    })
}

/// Whether an ancestor is safe: owned by root or `user`, and not writable by
/// group or others unless sticky.
pub(super) fn judge_ancestor(owner: u32, mode: u32, user: u32) -> bool {
    let trusted_owner = owner == ROOT_USER || owner == user;
    let closed_to_writers = mode & ANCESTOR_WRITE_BITS == 0 || mode & STICKY_BIT != 0;
    trusted_owner && closed_to_writers
}

/// Creates the final directory with mode `0700` and opens it; `Some` when this
/// call created it, `None` when it exists already (the check then judges it).
fn create_leaf(path: &Path, resolved: &Path) -> Result<Option<CreatedDir>, DataDirError> {
    create_private_dir(resolved).map_err(|source| DataDirError::Create {
        path: path.to_owned(),
        source,
    })
}

/// Opens the final directory without following a link: every later judgement
/// reads this descriptor, never the path again.
fn open_leaf(path: &Path, resolved: &Path) -> Result<OwnedFd, DataDirError> {
    open_dir_nofollow(resolved).map_err(|error| {
        match error.raw_os_error().map(Errno::from_raw_os_error) {
            Some(Errno::NOENT) => DataDirError::Missing {
                path: path.to_owned(),
            },
            // Linux answers `ENOTDIR` for a link under `O_DIRECTORY | O_NOFOLLOW`
            // and `ELOOP` for one under `O_NOFOLLOW` alone (macOS may answer either):
            // both are a refusal, the lookup only chooses the message.
            Some(Errno::NOTDIR | Errno::LOOP) => not_a_directory_or_symlink(path, resolved),
            _ => DataDirError::Open {
                path: path.to_owned(),
                source: error,
            },
        }
    })
}

fn not_a_directory_or_symlink(path: &Path, resolved: &Path) -> DataDirError {
    let is_symlink = fs::symlink_metadata(resolved).is_ok_and(|metadata| metadata.is_symlink());
    if is_symlink {
        DataDirError::Symlink {
            path: path.to_owned(),
        }
    } else {
        DataDirError::NotADirectory {
            path: path.to_owned(),
        }
    }
}

/// Why `judge_leaf` refused.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum LeafRefusal {
    /// The descriptor is not a directory.
    NotADirectory,
    /// The directory belongs to `owner`, not to the node's user.
    NotOwned { owner: u32 },
    /// The group or others have a permission bit (`mode` holds the bits).
    OpenToOthers { mode: u32 },
}

/// Judges the data directory from what `fstat` of the open descriptor said.
pub(super) fn judge_leaf(
    owner: u32,
    mode: u32,
    is_directory: bool,
    user: u32,
) -> Result<(), LeafRefusal> {
    if !is_directory {
        return Err(LeafRefusal::NotADirectory);
    }
    if owner != user {
        return Err(LeafRefusal::NotOwned { owner });
    }
    if mode & LEAF_FORBIDDEN_BITS != 0 {
        return Err(LeafRefusal::OpenToOthers {
            mode: mode & PERMISSION_BITS,
        });
    }
    Ok(())
}

fn judge_open_leaf(path: &Path, leaf: &OwnedFd, user: u32) -> Result<(), DataDirError> {
    let stat = fstat(leaf).map_err(|errno| DataDirError::Open {
        path: path.to_owned(),
        source: errno.into(),
    })?;
    let is_directory = FileType::from_raw_mode(stat.st_mode).is_dir();
    judge_leaf(stat.st_uid, mode_bits(&stat), is_directory, user).map_err(
        |refusal| match refusal {
            LeafRefusal::NotADirectory => DataDirError::NotADirectory {
                path: path.to_owned(),
            },
            LeafRefusal::NotOwned { owner } => DataDirError::NotOwned {
                path: path.to_owned(),
                owner,
                user,
            },
            LeafRefusal::OpenToOthers { mode } => DataDirError::OpenToOthers {
                path: path.to_owned(),
                mode,
            },
        },
    )?;
    #[cfg(target_os = "macos")]
    crate::owner_only::judge_descriptor(std::os::fd::AsFd::as_fd(leaf)).map_err(|_refusal| {
        DataDirError::ExtendedAcl {
            path: path.to_owned(),
            object: path.to_owned(),
        }
    })?;
    Ok(())
}

/// Why `judge_entry` refused.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum EntryRefusal {
    /// The entry belongs to `owner`, neither root nor the node's user.
    ForeignOwner { owner: u32 },
    /// A file (not a directory) has `links` names: another name for it may sit
    /// in a directory that the node does not guard.
    HardLinked { links: u64 },
}

/// Judges an entry of the data directory from what `statat` said: owned by
/// root (the `lost+found` of a mounted file system) or by `user`, and a
/// non-directory with exactly one name. The owner rule alone would accept a
/// file that another user hard-linked while the directory was loose (on a host
/// without `fs.protected_hardlinks`) and keeps reading, or a node-owned inode
/// that the other user can write through its own name.
pub(super) fn judge_entry(
    owner: u32,
    is_directory: bool,
    links: u64,
    user: u32,
) -> Result<(), EntryRefusal> {
    if owner != ROOT_USER && owner != user {
        return Err(EntryRefusal::ForeignOwner { owner });
    }
    if !is_directory && links > 1 {
        return Err(EntryRefusal::HardLinked { links });
    }
    Ok(())
}

/// The `st_mode` of `stat` as the judges take it: `mode_t` is `u32` on Linux
/// and `u16` on Apple targets, so the conversion is not always one.
#[cfg_attr(
    any(target_os = "linux", target_os = "android"),
    expect(
        clippy::useless_conversion,
        reason = "`mode_t` is `u32` on Linux and `u16` on Apple targets"
    )
)]
fn mode_bits(stat: &Stat) -> u32 {
    u32::from(stat.st_mode)
}

/// The number of names of the inode `stat` describes. The field is `u64` on
/// some targets and `u32` on others, so the conversion is not always one.
#[allow(
    clippy::useless_conversion,
    reason = "`st_nlink` is `u64` on x86_64 and `u32` on aarch64"
)]
fn link_count(stat: &Stat) -> u64 {
    u64::from(stat.st_nlink)
}

/// Reads the entries of the open directory (one level, never through a link)
/// and refuses the first one that `judge_entry` refuses: a file planted while
/// the directory was loose survives a later `chmod 700`. On macOS the
/// extended ACL of each entry is read below `resolved`, the path the leaf was
/// opened at, so the configured parent is not resolved a second time.
#[cfg_attr(
    not(target_os = "macos"),
    expect(
        unused_variables,
        reason = "the extended ACL of an entry is read on macOS only; elsewhere the mode bits carry every grant"
    )
)]
pub(super) fn require_entries_of_trusted_owners(
    path: &Path,
    resolved: &Path,
    leaf: &OwnedFd,
    user: u32,
) -> Result<(), DataDirError> {
    let read_error = |errno: Errno| DataDirError::Read {
        path: path.to_owned(),
        source: errno.into(),
    };
    for entry in Dir::read_from(leaf).map_err(read_error)? {
        let entry = entry.map_err(read_error)?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let stat = statat(leaf, name, AtFlags::SYMLINK_NOFOLLOW).map_err(read_error)?;
        let is_directory = FileType::from_raw_mode(stat.st_mode).is_dir();
        judge_entry(stat.st_uid, is_directory, link_count(&stat), user).map_err(|refusal| {
            let entry = name.to_string_lossy().into_owned();
            match refusal {
                EntryRefusal::ForeignOwner { owner } => DataDirError::ForeignEntry {
                    path: path.to_owned(),
                    entry,
                    owner,
                    user,
                },
                EntryRefusal::HardLinked { links } => DataDirError::HardLinked {
                    path: path.to_owned(),
                    entry,
                    links,
                },
            }
        })?;
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let entry_path = resolved.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            crate::owner_only::judge_path_no_follow(&entry_path).map_err(|_refusal| {
                DataDirError::ExtendedAcl {
                    path: path.to_owned(),
                    object: entry_path.clone(),
                }
            })?;
        }
    }
    Ok(())
}
