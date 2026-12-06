// SPDX-License-Identifier: AGPL-3.0-only
//! The Linux half of [`super`]: the walk of the ancestors, the judgement of the
//! volume, the open and the judgement of the directory, and the check of its
//! entries. The judges are pure functions over plain values (user id, mode,
//! type, device), so a test reaches each half of each rule without a second
//! user on the machine or a mount.

use std::{
    fs::{self, DirBuilder},
    io,
    os::{
        fd::{AsFd as _, OwnedFd},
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
use crate::key_files::volume;

/// The mode a missing data directory is created with, and set to on the open
/// descriptor right after the create (a `umask` of `0277` would leave `0500`).
pub(super) const DATA_DIR_MODE: u32 = 0o700;
/// The permission bits that the group and others must not have on the data
/// directory: the same owner-only rule as the key files (`key_files`), and
/// reading or entering it would leak the metadata of the mailboxes.
const LEAF_FORBIDDEN_BITS: u32 = 0o077;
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
    if create {
        refuse_volume_before_create(path, &resolved, &parent, volume::refuse_ownerless_volume_at)?;
    }
    let created = create && create_leaf(path, &resolved)?;
    let leaf = open_leaf(path, &resolved)?;
    // The volume first: on a share or an overlay the owner and the mode that
    // the checks below read are no proof (threat model section 2.16).
    volume::refuse_ownerless_volume_of_descriptor(leaf.as_fd())
        .map_err(|source| volume_refusal(path, source))?;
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

/// Judges the volume of `parent` with `judge` when the data directory is not
/// there, so that nothing is created on a volume the open directory would fail.
/// A directory that is there is judged on its own descriptor only: its parent
/// may be on another volume, as `/` (the overlay of the image) is for the
/// `/data` volume of the container.
pub(super) fn refuse_volume_before_create(
    path: &Path,
    resolved: &Path,
    parent: &Path,
    judge: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<(), DataDirError> {
    if fs::symlink_metadata(resolved).is_ok() {
        return Ok(());
    }
    judge(parent).map_err(|source| volume_refusal(path, source))
}

/// The refusal of the volume of the data directory or of its parent.
fn volume_refusal(path: &Path, source: io::Error) -> DataDirError {
    DataDirError::Volume {
        path: path.to_owned(),
        source,
    }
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
/// group or others unless sticky. The one rule of the ancestors, shared with the
/// directory of a profile (`key_files/directory.rs`).
pub(super) fn judge_ancestor(owner: u32, mode: u32, user: u32) -> bool {
    crate::key_files::directory::ancestor_is_closed(owner, mode, user)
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

/// What `statat` (no link followed) found at an entry of the data directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryKind {
    /// A directory.
    Directory,
    /// A symbolic link.
    Link,
    /// Anything else: a regular file, a socket, a FIFO, a device.
    Other,
}

impl EntryKind {
    /// The kind of the entry whose `st_mode` is `mode`.
    fn of(mode: u32) -> Self {
        let file_type = FileType::from_raw_mode(mode);
        if file_type.is_dir() {
            Self::Directory
        } else if file_type.is_symlink() {
            Self::Link
        } else {
            Self::Other
        }
    }
}

/// Why `judge_entry` refused.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum EntryRefusal {
    /// The entry is on another device than the directory: a mount point.
    OtherVolume,
    /// The entry is a symbolic link.
    Link,
    /// The entry belongs to `owner`, neither root nor the node's user.
    ForeignOwner { owner: u32 },
    /// A file (not a directory) has `links` names: another name for it may sit
    /// in a directory that the node does not guard.
    HardLinked { links: u64 },
}

/// Judges an entry of the data directory from what `statat` said: on the
/// device of the directory (`leaf_device`), no symbolic link, owned by root
/// (the `lost+found` of a mounted file system) or by `user`, and a
/// non-directory with exactly one name. The volume rule judged the volume of
/// the directory only, and every store reopens its file by path, so a mount on
/// an entry (a share mounted on `directory.db`) or a link (`directory.db`
/// pointing into a share, which `SQLite` follows) would put that file on a
/// volume nothing judged; the node and `SQLite` create no link. The owner
/// rule alone would accept a file that another user hard-linked while the
/// directory was loose (on a host without `fs.protected_hardlinks`) and keeps
/// reading, or a node-owned inode that the other user can write through its
/// own name.
pub(super) fn judge_entry(
    owner: u32,
    kind: EntryKind,
    links: u64,
    device: u64,
    leaf_device: u64,
    user: u32,
) -> Result<(), EntryRefusal> {
    if device != leaf_device {
        return Err(EntryRefusal::OtherVolume);
    }
    if kind == EntryKind::Link {
        return Err(EntryRefusal::Link);
    }
    if owner != ROOT_USER && owner != user {
        return Err(EntryRefusal::ForeignOwner { owner });
    }
    if kind != EntryKind::Directory && links > 1 {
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
/// the directory was loose survives a later `chmod 700`, and a mount or a link
/// on an entry puts it on another volume.
pub(super) fn require_entries_of_trusted_owners(
    path: &Path,
    leaf: &OwnedFd,
    user: u32,
) -> Result<(), DataDirError> {
    let read_error = |errno: Errno| DataDirError::Read {
        path: path.to_owned(),
        source: errno.into(),
    };
    let leaf_device = fstat(leaf).map_err(read_error)?.st_dev;
    for entry in Dir::read_from(leaf).map_err(read_error)? {
        let entry = entry.map_err(read_error)?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let stat = statat(leaf, name, AtFlags::SYMLINK_NOFOLLOW).map_err(read_error)?;
        judge_entry(
            stat.st_uid,
            EntryKind::of(stat.st_mode),
            link_count(&stat),
            stat.st_dev,
            leaf_device,
            user,
        )
        .map_err(|refusal| {
            let entry = name.to_string_lossy().into_owned();
            match refusal {
                EntryRefusal::OtherVolume => DataDirError::MountedEntry {
                    path: path.to_owned(),
                    entry,
                },
                EntryRefusal::Link => DataDirError::LinkedEntry {
                    path: path.to_owned(),
                    entry,
                },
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
