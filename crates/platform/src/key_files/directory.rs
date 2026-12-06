// SPDX-License-Identifier: AGPL-3.0-only
//! Who may change the directory of a profile and the directories above it.
//!
//! A file is owner-only only while no other local user can change the directory it is in. The
//! owner of a directory may add an inheritable access control entry to it (macOS) that every
//! file created there afterwards carries, the journal `SQLite` creates on its own included;
//! whoever may write a directory may plant a file in it before `SQLite` creates that file; and
//! whoever may change a directory above it may rename the profile directory away and put one of
//! their own in its place. So the directory a profile file is created in, and every directory
//! above it, is judged before anything is created there (unix):
//!
//! 1. the directory itself: owned by the effective user of this process; no write bit for the
//!    group or others, sticky or not (a sticky directory still lets them create a new name); on
//!    macOS no access control entry that may grant access (module `acl`);
//! 2. every directory above it, up to `/`: owned by root or that user; no write bit for the group
//!    or others unless sticky (in a sticky directory, such as `/tmp`, a user renames or removes
//!    only what they own); on macOS no entry that may grant access either.
//!
//! The path is made canonical first, then walked from `/` down with `lstat`: a name that is not
//! a directory (a link swapped in after the canonicalization) is refused, and on macOS the list
//! is read on a descriptor that must be the directory the `lstat` saw. A directory that passed
//! can be changed only by root or the user, and so can every name in the walk above it, so each
//! answer holds against another local user for as long as the profile is open. The profile lock
//! keeps the identity (device, inode) of the directory it judged, and a key-file write is refused
//! once the path names another directory (`ProfileLock::verify_directory`).
//!
//! The rule of the ancestors is the one of the node's data directory (`data_dir`), whose judge
//! calls [`ancestor_is_closed`]. Off unix the platform creates no profile file (module
//! `off_unix`), and nothing is judged here.

#[cfg(any(test, unix))]
use std::io;
#[cfg(unix)]
use std::path::Path;

#[cfg(any(test, unix))]
use super::acl::GRANTING_DIRECTORY;

/// The refusal of a profile directory of another owner: no path, no user id.
#[cfg(any(test, unix))]
const DIRECTORY_NOT_OWNED: &str = "the profile directory belongs to another user, who could give others access to the files in it";

/// The refusal of a profile directory the group or others may write.
#[cfg(any(test, unix))]
pub(crate) const DIRECTORY_WRITABLE: &str =
    "other users can write to the profile directory (`chmod go-w` on it removes that)";

/// The refusal of an ancestor another user may change by its owner or its bits.
#[cfg(any(test, unix))]
const ANCESTOR_WRITABLE: &str = "a directory above the profile directory can be changed by another user, who could replace the profile directory";

/// The refusal of an ancestor whose access control list may grant access (macOS).
#[cfg(any(test, unix))]
const ANCESTOR_GRANTS: &str = "a directory above the profile directory gives another user access through an access control entry (`ls -led` shows it)";

/// The refusal of a name in the walk that is no directory.
#[cfg(unix)]
const NOT_A_DIRECTORY: &str = "a name in the path of the profile directory is not a directory";

/// The user id of root, a trusted owner of ancestors.
#[cfg(any(test, unix))]
const ROOT_USER: u32 = 0;
/// The permission bits that let the group or others write a directory.
#[cfg(any(test, unix))]
const WRITE_BITS_OF_OTHERS: u32 = 0o022;
/// The sticky bit.
#[cfg(any(test, unix))]
const STICKY_BIT: u32 = 0o1000;

/// The identity of a judged directory: its device and inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

/// Where a judged directory stands in the walk.
#[cfg(any(test, unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The directory the profile files are in.
    Directory,
    /// A directory above it.
    Ancestor,
}

/// Whether an ancestor is closed to other users by its owner and bits: owned by root or `user`,
/// and not writable by the group or others unless sticky. Also the rule of the ancestors of the
/// node's data directory (`data_dir`).
#[cfg(any(test, unix))]
pub(crate) fn ancestor_is_closed(owner: u32, mode: u32, user: u32) -> bool {
    let trusted_owner = owner == ROOT_USER || owner == user;
    let closed_to_writers = mode & WRITE_BITS_OF_OTHERS == 0 || mode & STICKY_BIT != 0;
    trusted_owner && closed_to_writers
}

/// The judgement of one directory of the walk on plain values (its owner, its `st_mode`, the
/// user, whether its list may grant access), so every clause is tested on every host.
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] with the fixed line of the first clause that fails.
#[cfg(any(test, unix))]
fn judge(place: Place, owner: u32, mode: u32, user: u32, grants: bool) -> io::Result<()> {
    let refusal = match place {
        Place::Directory if owner != user => Some(DIRECTORY_NOT_OWNED),
        Place::Directory if mode & WRITE_BITS_OF_OTHERS != 0 => Some(DIRECTORY_WRITABLE),
        Place::Directory if grants => Some(GRANTING_DIRECTORY),
        Place::Ancestor if !ancestor_is_closed(owner, mode, user) => Some(ANCESTOR_WRITABLE),
        Place::Ancestor if grants => Some(ANCESTOR_GRANTS),
        Place::Directory | Place::Ancestor => None,
    };
    match refusal {
        Some(text) => Err(io::Error::new(io::ErrorKind::PermissionDenied, text)),
        None => Ok(()),
    }
}

/// Judges the directory `path` is in and every directory above it by the rules of the module
/// documentation, and answers the identity of the directory judged.
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] for a directory or an ancestor the rules refuse;
/// [`io::ErrorKind::InvalidInput`] for a name in the walk that is not a directory; the error of
/// the canonicalization, of an `lstat`, or (macOS) of the read of a list.
#[cfg(unix)]
pub(crate) fn judge_directory_of(path: &Path) -> io::Result<DirectoryIdentity> {
    let directory = std::fs::canonicalize(super::temporaries::directory_of(path))?;
    let user = rustix::process::geteuid().as_raw();
    let mut walk: Vec<&Path> = directory.ancestors().collect();
    walk.reverse();
    let mut identity = None;
    for step in walk {
        let place = if step == directory {
            Place::Directory
        } else {
            Place::Ancestor
        };
        identity = Some(judge_step(step, place, user)?);
    }
    identity.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, NOT_A_DIRECTORY))
}

/// One step of the walk: the `lstat` of `step` must be a directory, judged on its owner and
/// bits and (macOS) on the list of a descriptor of that same directory.
#[cfg(unix)]
fn judge_step(step: &Path, place: Place, user: u32) -> io::Result<DirectoryIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    let named = std::fs::symlink_metadata(step)?;
    if !named.file_type().is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, NOT_A_DIRECTORY));
    }
    let grants = super::acl::directory_grants_access(step, &named)?;
    judge(place, named.uid(), named.mode(), user, grants)?;
    Ok(DirectoryIdentity {
        device: named.dev(),
        inode: named.ino(),
    })
}

/// The refusal of a file of the profile that may have been planted: no path, no user id.
#[cfg(any(test, unix))]
pub(crate) const ENTRY_PLANTED: &str = "a file of the profile belongs to another user, is on \
                                        another volume or has a second name, so it may have been planted \
                                        while the directory was open to others (`ls -li` shows it; \
                                        remove it)";

/// The names beside the database whose entries are judged, by their suffix, and whether the
/// file is opened in place (`true`: `SQLite` or the profile lock opens and writes the file that
/// is there, so it must have no second name) or only ever replaced or read (`false`: a key file
/// and the attempt list are written through an exclusive temporary and a rename, and a key file
/// is linked into place, so it may have a second name for a moment). The empty suffix is the
/// database itself.
#[cfg(unix)]
fn judged_entries() -> [(String, bool); 9] {
    use super::SiblingFile;
    [
        (String::new(), true),
        (SiblingFile::Journal.suffix(), true),
        (SiblingFile::Wal.suffix(), true),
        (SiblingFile::Shm.suffix(), true),
        (SiblingFile::Staging.suffix(), true),
        (SiblingFile::StagingJournal.suffix(), true),
        (crate::profile_lock::LOCK_SUFFIX.to_owned(), true),
        (SiblingFile::KeyFile.suffix(), false),
        (SiblingFile::AttemptList.suffix(), false),
    ]
}

/// The judgement of one entry beside the database on plain values (its owner, whether `lstat`
/// shows a regular file, its link count, its device, the device of the directory, the user,
/// whether it is opened in place), so every clause is tested on every host. A file planted while
/// the directory was open to others survives a later `chmod go-w`, and `SQLite` writes the pages
/// it journals into a `-journal` that is there (the node's data directory has the same rule,
/// `data_dir`). An entry of the user's own that is no regular file (a link, a directory) is left
/// to its reader, which refuses it: `SQLite` opens no journal through a link, and the store and
/// the promotion refuse a link or a directory at a profile name.
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] with [`ENTRY_PLANTED`] for an entry of another owner
/// (whatever its type), one on another device than the directory (a mount point), and a regular
/// file opened in place that has a second name.
#[cfg(any(test, unix))]
fn judge_entry(
    owner: u32,
    is_regular_file: bool,
    links: u64,
    device: u64,
    directory_device: u64,
    user: u32,
    in_place: bool,
) -> io::Result<()> {
    let planted =
        owner != user || device != directory_device || (in_place && is_regular_file && links != 1);
    if planted {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            ENTRY_PLANTED,
        ))
    } else {
        Ok(())
    }
}

/// Judges the entries of the profile files beside `path` (the database) in the directory the walk
/// judged as `directory`, by `lstat`: an entry that is not there passes, every other one must
/// pass [`judge_entry`]. Called after [`judge_directory_of`], before any file of the profile is
/// opened (the profile lock, the check of a first run, the probe of a profile).
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] with [`ENTRY_PLANTED`]; the error of the
/// canonicalization or of an `lstat` other than a missing entry.
#[cfg(unix)]
pub(crate) fn judge_entries_of(path: &Path, directory: DirectoryIdentity) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let Some(name) = path.file_name() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, NOT_A_DIRECTORY));
    };
    let canonical = std::fs::canonicalize(super::temporaries::directory_of(path))?;
    let user = rustix::process::geteuid().as_raw();
    for (suffix, in_place) in judged_entries() {
        let mut entry = name.to_owned();
        entry.push(&suffix);
        let metadata = match std::fs::symlink_metadata(canonical.join(entry)) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        judge_entry(
            metadata.uid(),
            metadata.file_type().is_file(),
            metadata.nlink(),
            metadata.dev(),
            directory.device,
            user,
            in_place,
        )?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) use off_unix::{judge_directory_of, judge_entries_of};

/// The judgement off unix, compiled in every test build so that its one answer is tested on every
/// host.
#[cfg(any(test, not(unix)))]
pub(crate) mod off_unix {
    use std::io;
    use std::path::Path;

    use super::DirectoryIdentity;

    /// Off unix no profile file is created (module `off_unix` of `key_files` refuses first):
    /// nothing is judged, and every directory has the one identity.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "one fallible signature on every platform: a unix directory can be refused"
    )]
    pub(crate) fn judge_directory_of(_path: &Path) -> io::Result<DirectoryIdentity> {
        Ok(DirectoryIdentity {
            device: 0,
            inode: 0,
        })
    }

    /// Off unix no profile file is created: no entry is judged.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "one fallible signature on every platform: a unix entry can be refused"
    )]
    pub(crate) fn judge_entries_of(_path: &Path, _directory: DirectoryIdentity) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
