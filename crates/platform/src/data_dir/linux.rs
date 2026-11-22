// SPDX-License-Identifier: AGPL-3.0-only
//! The Linux half of [`super`]: the walk of the ancestors, the open and the
//! judgement of the directory, and the check of its entries. The judges are
//! pure functions over plain values (user id, mode, type), so a test reaches
//! each half of each rule without a second user on the machine.

use std::{
    fs::{self, DirBuilder},
    io,
    os::{
        fd::OwnedFd,
        unix::fs::{DirBuilderExt as _, MetadataExt as _},
    },
    path::{Path, PathBuf},
};

use rustix::{
    fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, fchmod, fstat, open, statat},
    io::Errno,
    process::geteuid,
};

use super::{DataDir, DataDirError};

/// The mode a missing data directory is created with, and set to on the open
/// descriptor right after the create (a `umask` of `0277` would leave `0500`).
pub(super) const DATA_DIR_MODE: u32 = 0o700;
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
/// How the data directory is opened: as a directory (so a file of any mode
/// answers `ENOTDIR` before the permission check, and the open of a file nobody
/// can read is a refusal and not an I/O error), never through a final link, and
/// not inherited by a child process. Built with `union`, not `|`, so no operator
/// stands here to be swapped for another that gives the same value.
const OPEN_LEAF_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The user the node runs as.
pub(super) fn effective_user() -> u32 {
    geteuid().as_raw()
}

/// The work of `prepare` and `check`: `user` is a parameter so the tests reach
/// the owner halves of the rules as a user that is not root.
pub(super) fn prepare_as(path: &Path, create: bool, user: u32) -> Result<DataDir, DataDirError> {
    let leaf_name = path.file_name().ok_or_else(|| DataDirError::NoName {
        path: path.to_owned(),
    })?;
    let parent = canonical_parent(path)?;
    require_safe_ancestors(path, &parent, user)?;
    // Everything below uses the resolved path: a link in the configured parent
    // is followed once, here.
    let resolved = parent.join(leaf_name);
    let created = create && create_leaf(path, &resolved)?;
    let leaf = open_leaf(path, &resolved)?;
    if created {
        #[expect(
            clippy::disallowed_methods,
            reason = "the mode 0700 of the data directory this call created, set through its open descriptor"
        )]
        let changed = fchmod(&leaf, Mode::from_raw_mode(DATA_DIR_MODE));
        changed.map_err(|errno| DataDirError::Create {
            path: path.to_owned(),
            source: errno.into(),
        })?;
    }
    judge_open_leaf(path, &leaf, user)?;
    require_entries_of_trusted_owners(path, &leaf, user)?;
    Ok(DataDir { path: resolved })
}

/// The canonical form of the parent; an empty parent (`data`) is the working
/// directory.
fn canonical_parent(path: &Path) -> Result<PathBuf, DataDirError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::canonicalize(parent).map_err(|source| DataDirError::ParentMissing {
        path: path.to_owned(),
        source,
    })
}

/// Walks `/` down to `parent` with `lstat` and refuses the first ancestor that
/// `judge_ancestor` refuses. A safe ancestor can only be changed by root or the
/// node's user, so each answer stands against another local user.
fn require_safe_ancestors(path: &Path, parent: &Path, user: u32) -> Result<(), DataDirError> {
    let mut ancestors: Vec<&Path> = parent.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        let metadata =
            fs::symlink_metadata(ancestor).map_err(|source| DataDirError::ParentMissing {
                path: path.to_owned(),
                source,
            })?;
        if !judge_ancestor(metadata.uid(), metadata.mode(), user) {
            return Err(DataDirError::UnsafeAncestor {
                path: path.to_owned(),
                ancestor: ancestor.to_owned(),
                owner: metadata.uid(),
                mode: metadata.mode() & PERMISSION_BITS,
                user,
            });
        }
    }
    Ok(())
}

/// Whether an ancestor is safe: owned by root or `user`, and not writable by
/// group or others unless sticky.
pub(super) fn judge_ancestor(owner: u32, mode: u32, user: u32) -> bool {
    let trusted_owner = owner == ROOT_USER || owner == user;
    let closed_to_writers = mode & ANCESTOR_WRITE_BITS == 0 || mode & STICKY_BIT != 0;
    trusted_owner && closed_to_writers
}

/// Creates the final directory with mode `0700`; `true` when this call created
/// it, `false` when it exists already (the check then judges it).
fn create_leaf(path: &Path, resolved: &Path) -> Result<bool, DataDirError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one creator of the data directory, mode 0700, never over one that is there"
    )]
    let created = DirBuilder::new().mode(DATA_DIR_MODE).create(resolved);
    match created {
        Ok(()) => Ok(true),
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(source) => Err(DataDirError::Create {
            path: path.to_owned(),
            source,
        }),
    }
}

/// Opens the final directory without following a link: every later judgement
/// reads this descriptor, never the path again.
fn open_leaf(path: &Path, resolved: &Path) -> Result<OwnedFd, DataDirError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one opener of the data directory: read only, no link followed"
    )]
    let opened = open(resolved, OPEN_LEAF_FLAGS, Mode::empty());
    opened.map_err(|errno| match errno {
        Errno::NOENT => DataDirError::Missing {
            path: path.to_owned(),
        },
        // Linux answers `ENOTDIR` for a link under `O_DIRECTORY | O_NOFOLLOW`
        // and `ELOOP` for one under `O_NOFOLLOW` alone: both are a refusal, the
        // lookup only chooses the message.
        Errno::NOTDIR | Errno::LOOP => not_a_directory_or_symlink(path, resolved),
        other => DataDirError::Open {
            path: path.to_owned(),
            source: other.into(),
        },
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
    judge_leaf(stat.st_uid, stat.st_mode, is_directory, user).map_err(|refusal| match refusal {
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
    })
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
/// the directory was loose survives a later `chmod 700`.
pub(super) fn require_entries_of_trusted_owners(
    path: &Path,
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
    }
    Ok(())
}
