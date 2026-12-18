// SPDX-License-Identifier: AGPL-3.0-only
//! Owner-only files and directories (ADR 0008 sections 2.1 and 2.10): the
//! exclusive create of a new file with mode `0600`, and the restriction of a
//! file to `0600` and of a directory to `0700`. No function takes a mode or a
//! flag; the only mode argument is the test-only `set_mode_for_a_test` (feature
//! `test-support`).
//!
//! [`create_new`] mints a [`NewFile`]: the one value that may remove the file it
//! made ([`NewFile::discard`]) or become the synced temporary a commit of the
//! barrier takes ([`NewFile::write_and_sync`]). Each spends the value, so a file
//! is removed at most once and never after it was kept. Off unix nothing makes
//! a file owner-only yet: nothing is created and nothing is restricted.

use std::fmt;
use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use crate::barrier::{SyncedTemporary, remove_uncommitted};
#[cfg(not(unix))]
use crate::off_unix::{create_exclusive, restrict, restrict_directory};

/// The mode of every new or restricted file and of the lock sidecar (ADR 0008
/// sections 2.1 and 2.10).
#[cfg(unix)]
pub(crate) const OWNER_ONLY_FILE_MODE: u32 = 0o600;
/// The mode of a restricted directory: only the owner may list or enter it.
#[cfg(unix)]
const OWNER_ONLY_DIRECTORY_MODE: u32 = 0o700;

/// `mode` as the `rustix` mode of an open or a `fchmod`. `mode_t` is `u32` on
/// Linux and `u16` on Apple targets; every mode of this crate is at most
/// `0o777`, so it fits both, and a bit above them is dropped, never set.
#[cfg(unix)]
pub(crate) fn rustix_mode(mode: u32) -> rustix::fs::Mode {
    rustix::fs::Mode::from_bits_truncate(mode as rustix::fs::RawMode)
}

/// A file that [`create_new`] made: exclusive, owner-only, open for writing.
///
/// Only [`create_new`] makes one; no `Clone`, `Default` or struct literal.
/// Dropping it closes the file and keeps it.
#[must_use]
pub struct NewFile {
    /// The open file.
    file: File,
    /// Where it was created; never printed (a path names the profile).
    path: PathBuf,
}

/// Shows no path: the path names the profile.
impl fmt::Debug for NewFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("NewFile").finish_non_exhaustive()
    }
}

impl NewFile {
    /// Writes `bytes`, syncs the file and closes it: the temporary a commit of
    /// the barrier takes.
    ///
    /// # Errors
    ///
    /// The write or the sync failed; the file is then removed again (best
    /// effort, its own removal error is not returned).
    pub fn write_and_sync(self, bytes: &[u8]) -> io::Result<SyncedTemporary> {
        // The file is closed at the end of the block, before any removal, so the
        // removal also works where an open file cannot be deleted.
        let (written, path) = {
            let Self { mut file, path } = self;
            (file.write_all(bytes).and_then(|()| file.sync_all()), path)
        };
        match written {
            Ok(()) => Ok(SyncedTemporary::minted(path)),
            Err(error) => {
                let _ = remove_uncommitted(&path);
                Err(error)
            }
        }
    }

    /// Writes `bytes`, syncs the file and the directory that holds it, and keeps
    /// the file at its own name with mode exactly `0600` (a `umask` cannot leave
    /// it narrower; the mode is set as [`restrict_to_owner`] sets it): a file
    /// that is complete and durable, never a temporary of a commit. The bytes
    /// go from the caller's slice to the file with no copy here, so a locked
    /// block is not duplicated.
    ///
    /// # Errors
    ///
    /// Any step failed; the file this create made is then removed again (best
    /// effort, its own removal error is not returned), so no half-written file
    /// stays at the name.
    pub fn write_sync_and_keep(self, bytes: &[u8]) -> io::Result<()> {
        // The file is closed at the end of the block, before any removal.
        let (kept, path) = {
            let Self { mut file, path } = self;
            let kept = restrict(&path)
                .and_then(|()| file.write_all(bytes))
                .and_then(|()| file.sync_all())
                .and_then(|()| sync_entry(&path));
            (kept, path)
        };
        if let Err(error) = kept {
            let _ = remove_uncommitted(&path);
            return Err(error);
        }
        Ok(())
    }

    /// Keeps the file: the open handle, and no way left to remove it here.
    #[must_use]
    pub fn into_file(self) -> File {
        self.file
    }

    /// Closes the file and removes it: the file this create made, once.
    ///
    /// # Errors
    ///
    /// The removal failed; the file may then still be there.
    pub fn discard(self) -> io::Result<()> {
        // Closed at the end of the block, before the removal.
        let path = {
            let Self { file: _file, path } = self;
            path
        };
        remove_uncommitted(&path)
    }
}

/// Creates `path` exclusively (`O_CREAT | O_EXCL`) with mode `0600` and opens it
/// for writing; a file that is there is never touched.
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`] when `path` exists,
/// [`io::ErrorKind::Unsupported`] off unix (before any create), or any other
/// failure of the create; nothing is created then.
pub fn create_new(path: &Path) -> io::Result<NewFile> {
    let file = create_exclusive(path)?;
    Ok(NewFile {
        file,
        path: path.to_owned(),
    })
}

/// Sets the file at `path` back to mode `0600`.
///
/// # Errors
///
/// The mode cannot be changed; [`io::ErrorKind::Unsupported`] off unix, never
/// success.
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    restrict(path)
}

/// Sets the directory at `path` to mode `0700`: `true` once done, `false` where
/// the platform keeps no permission bits (off unix), so a caller carries no
/// `cfg`.
///
/// # Errors
///
/// The mode cannot be changed.
pub fn restrict_directory_to_owner(path: &Path) -> io::Result<bool> {
    restrict_directory(path)
}

/// Sets the permission bits of `path` to `mode`, for the tests that plant a
/// too-open file or directory: `true` once done, `false` where the platform
/// keeps no permission bits. Compiled only with the `test-support` feature (and
/// for the unit tests of this crate), so a product build has no mode argument
/// at all.
///
/// # Errors
///
/// The mode cannot be changed.
#[cfg(any(test, feature = "test-support"))]
pub fn set_mode_for_a_test(path: &Path, mode: u32) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(true)
    }
    #[cfg(not(unix))]
    crate::off_unix::set_mode(path, mode)
}

/// Syncs the directory that holds the new file at `path`.
#[cfg(unix)]
fn sync_entry(path: &Path) -> io::Result<()> {
    crate::barrier::sync_directory_of(path)
}

#[cfg(not(unix))]
use crate::off_unix::sync_directory as sync_entry;

#[cfg(unix)]
fn create_exclusive(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(OWNER_ONLY_FILE_MODE)
        .open(path)
}

#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(OWNER_ONLY_FILE_MODE))
}

#[cfg(unix)]
fn restrict_directory(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(OWNER_ONLY_DIRECTORY_MODE),
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests;
