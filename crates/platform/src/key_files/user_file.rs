// SPDX-License-Identifier: AGPL-3.0-only
//! A file the user names that is not a file of a profile: the contact card a
//! command writes at `--card-out`.
//!
//! A plain truncating write at a path the user typed can land on a file this
//! crate keeps next to a profile database: the key file `<db>.rootkey`, a
//! locator, a `SQLite` sidecar, the staging database, or the database itself. The
//! user would lose a profile without a message. [`write_user_file`] refuses
//! those targets before any file operation: the name is resolved first (a link
//! is followed, a dangling link is refused), so the check judges the file that
//! would really be written. The rule for the name is the one list of
//! [`crate::profile_lock`]'s `reserved_names` (no second table).
//!
//! The write itself is the replace of the key files, through the one barrier of
//! the crate: the bytes go to a fresh temporary file `<file>.tmp-<n>` beside the
//! resolved file, created exclusively (owner-only, so a name that exists, such as
//! a file of the user, is skipped and never touched), synced, renamed over the
//! file, and the directory is synced. A replace that fails removes that temporary
//! again; nothing else beside the file is created or removed.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{remove_temporary, replace, write_unique_temporary};
use crate::profile_lock::{LOCK_SUFFIX, reserved_names};

/// Writes `bytes` to `path`, replacing what is there, unless the file that
/// `path` names is a file of a profile.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`], with nothing written and nothing created,
/// for a path without a file name, a dangling symlink, a resolved file name that
/// ends in the tail of a file beside a profile (`.lock`, `.rootkey`,
/// `.locator-<kk>`, `-wal`, `-shm`, `-journal`, `.creating`, `.tmp`,
/// `.tmp-<n>`, any ASCII case) and a path with a `<path>.lock` beside it (a
/// profile database); otherwise the error of the file system or of the barrier
/// (see the module documentation), with the temporary removed again.
pub fn write_user_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let resolved = resolve(path)?;
    refuse_a_file_of_a_profile(&resolved)?;
    let temporary = write_unique_temporary(&resolved, bytes)?;
    replace(&temporary, &resolved).inspect_err(|_| {
        // Best effort, and the error of the replace stays the result. The name
        // was created by this call alone (exclusive create); a replace that
        // renamed it already has no temporary left to remove.
        let _ = remove_temporary(&temporary);
    })
}

/// The file `path` names with every link followed; a file that is not there yet
/// is named after the resolved directory it will be created in.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    let file_name = path
        .file_name()
        .ok_or_else(|| refused("the path has no file name"))?;
    if path.exists() {
        return fs::canonicalize(path);
    }
    if fs::symlink_metadata(path).is_ok() {
        return Err(refused("the path is a symlink to nothing"));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(fs::canonicalize(parent)?.join(file_name))
}

/// Refuses the resolved file when its name ends in a reserved tail or a lock
/// sidecar is beside it.
fn refuse_a_file_of_a_profile(resolved: &Path) -> io::Result<()> {
    let name = resolved
        .file_name()
        .ok_or_else(|| refused("the path has no file name"))?;
    if reserved_names::ends_in_reserved_tail(name.as_encoded_bytes()) {
        return Err(refused("the file is named like a file beside a profile"));
    }
    let mut sidecar = resolved.as_os_str().to_owned();
    sidecar.push(LOCK_SUFFIX);
    if fs::symlink_metadata(Path::new(&sidecar)).is_ok() {
        return Err(refused("the file is a profile database"));
    }
    Ok(())
}

fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

#[cfg(test)]
mod tests;

/// The failure path of the barrier move: a replace that fails leaves nothing of
/// its own beside the file.
#[cfg(test)]
mod failure_tests {
    use std::fs;
    use std::io;

    use super::write_user_file;

    /// A directory at the resolved name: the temporary is written beside it,
    /// the rename onto a directory fails, and that temporary is removed again.
    #[test]
    fn a_user_file_whose_replace_fails_leaves_no_temporary_beside_it() {
        let directory = tempfile::tempdir().unwrap();
        let card = directory.path().join("card.bin");
        fs::create_dir(&card).unwrap();

        let error = write_user_file(&card, b"the card").unwrap_err();

        // The rename's own error (`EISDIR`), not a refusal of the name.
        assert_eq!(error.kind(), io::ErrorKind::IsADirectory);
        assert!(fs::symlink_metadata(&card).unwrap().is_dir());
        let left: Vec<String> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["card.bin"]);
    }
}
