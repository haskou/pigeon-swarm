// SPDX-License-Identifier: AGPL-3.0-only
//! A file the user names that is not a file of a profile: the contact card a
//! command writes at `--card-out`. A plain write at a typed path could land on
//! a profile's key file, locator, `SQLite` sidecar, staging database or
//! database, and lose the profile without a message.
//!
//! [`write_user_file`] refuses those targets before any file operation, on the
//! resolved name (a link is followed, a dangling link refused), by the one list
//! of [`crate::profile_lock`]'s `reserved_names`. The write is the key files'
//! replace through the one barrier: a fresh exclusive owner-only temporary
//! `<file>.tmp-<n>` beside the file (an existing name is skipped, never
//! touched), synced, renamed, the directory synced; a failed sync or rename
//! removes that temporary. Nothing else is created or removed. The file is no
//! secret, so a volume that keeps no owner (module `volume`) is not refused
//! here. Notes: ADR 0008 section 2.10.2, `key_files/user_file.rs`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{replace, write_unique_temporary};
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
/// (see the module documentation); a failed file sync or rename removes the
/// temporary again.
pub fn write_user_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let resolved = resolve(path)?;
    refuse_a_file_of_a_profile(&resolved)?;
    let temporary = write_unique_temporary(&resolved, bytes)?;
    replace(&temporary, &resolved)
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
        crate::test_files::create_dir(&card).unwrap();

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
