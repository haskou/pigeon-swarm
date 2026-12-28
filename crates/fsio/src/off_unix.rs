// SPDX-License-Identifier: AGPL-3.0-only
//! The answers of the file functions on every target that is not unix.
//!
//! Off unix nothing in this crate can make a file owner-only, nor sync a
//! directory, yet, so each item answers [`io::ErrorKind::Unsupported`] with no
//! file-system call: never success (fail closed), and no barrier commit moves,
//! links or removes a file it cannot make durable. The two mode setters of a
//! directory answer `false` (no permission bits to set), so a caller carries no
//! `cfg`. The module is also compiled natively under `cfg(test)`. Gates: ADR
//! 0008 section 2.10.2.

use std::fs::File;
use std::io;
use std::path::Path;

use crate::key_file::KeyFileFacts;

/// The text of every refusal here: no path, no secret.
const UNSUPPORTED: &str = "owner-only files are not supported on this platform yet";

/// The one refusal every item answers.
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED)
}

/// The exclusive, owner-only create: nothing is created.
pub(crate) fn create_exclusive(_path: &Path) -> io::Result<File> {
    Err(unsupported())
}

/// The sync of the directory that holds `path`: not done, so no rename or
/// link is reported durable.
pub(crate) fn sync_directory(_path: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// The replace commit: it would end in [`sync_directory`], which is not done,
/// so nothing is renamed and the answer is that of the sync.
pub(crate) fn replace(_temporary: &Path, path: &Path) -> io::Result<()> {
    sync_directory(path)
}

/// The exclusive-create commit: nothing is linked, for the reason of
/// [`replace`].
pub(crate) fn link(_temporary: &Path, path: &Path) -> io::Result<()> {
    sync_directory(path)
}

/// The move commit: nothing is moved, for the reason of [`replace`].
pub(crate) fn move_onto(_from: &Path, to: &Path) -> io::Result<()> {
    sync_directory(to)
}

/// The removal commit: nothing is removed, for the reason of [`replace`].
pub(crate) fn remove_durably(path: &Path) -> io::Result<()> {
    sync_directory(path)
}

/// The removal of an uncommitted file: not done, because no such file is ever
/// created here ([`create_exclusive`]); a file at the name is not ours.
pub(crate) fn remove_uncommitted(_path: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// The restriction of the file at `path` to its owner: not done.
pub(crate) fn restrict(_path: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// The restriction of a directory to its owner: no permission bits to set.
#[expect(
    clippy::unnecessary_wraps,
    reason = "same fallible signature as the unix version, so callers do not branch on the platform"
)]
pub(crate) fn restrict_directory(_path: &Path) -> io::Result<bool> {
    Ok(false)
}

/// The open of the lock sidecar: refused before any open, because nothing
/// restricts the sidecar to its owner.
pub(crate) fn open_sidecar(_path: &Path) -> io::Result<File> {
    Err(unsupported())
}

/// The open of a key file for reading: nothing is opened, because nothing
/// here can judge the open descriptor.
pub(crate) fn open_key_file(_path: &Path) -> io::Result<File> {
    Err(unsupported())
}

/// The facts of an open key file: none are read.
pub(crate) fn key_file_facts(_file: &File) -> io::Result<KeyFileFacts> {
    Err(unsupported())
}

/// The open of the lock sidecar of a data directory: nothing is created.
pub(crate) fn open_data_dir_sidecar(_path: &Path) -> io::Result<File> {
    Err(unsupported())
}

/// Test support only: no permission bits to set, so `false`.
#[cfg(any(test, feature = "test-support"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same fallible signature as the unix version, so callers do not branch on the platform"
)]
pub(crate) fn set_mode(_path: &Path, _mode: u32) -> io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests;
