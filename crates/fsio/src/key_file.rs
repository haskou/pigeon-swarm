// SPDX-License-Identifier: AGPL-3.0-only
//! The open of a key file of the node, or of the settings file of the desktop
//! client, for reading (ADR 0031 sections 5.1 rule 4 and 5.3 rule 6): never
//! through a final link, never blocking on a pipe or a device, and judged on the
//! open descriptor, not on the path a moment later.
//!
//! [`open_no_follow`] opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY
//! | O_CLOEXEC` and mints an [`OpenedKeyFile`]. [`OpenedKeyFile::facts`] reads
//! the facts of that descriptor (`fstat`); the reads take a buffer or a cap
//! from the caller, so the caller decides how many bytes it accepts. No item
//! takes a flag or a mode, and nothing here shows a path. Off unix the open
//! answers [`io::ErrorKind::Unsupported`] before any file call.

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;

#[cfg(not(unix))]
use crate::off_unix::{key_file_facts as facts_of, open_key_file as open_file};
#[cfg(unix)]
use rustix::fs::{Mode, OFlags, open};

/// How a key file is opened: read-only, never through a final link (a link,
/// also a dangling one, answers `ELOOP`), without blocking on a pipe or a
/// device (the descriptor is judged "regular file" before any read), without
/// becoming the controlling terminal and not inherited by a child process.
/// Built with `union`, not `|`, so no operator stands here to be swapped for
/// another that gives the same value.
#[cfg(unix)]
const OPEN_KEY_FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// The mask of the permission, set-id and sticky bits of `st_mode`: the facts
/// report these and never the file type.
#[cfg(unix)]
const PERMISSION_BITS: u32 = 0o7777;

/// A key file opened by [`open_no_follow`], read through this one descriptor.
///
/// Only [`open_no_follow`] makes one; no `Clone`, `Default` or struct literal.
#[must_use]
pub struct OpenedKeyFile {
    /// The open descriptor; every fact and every read is about this file.
    file: File,
}

/// Shows no path: the path names the data of the node.
impl fmt::Debug for OpenedKeyFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedKeyFile")
            .finish_non_exhaustive()
    }
}

/// What `fstat` of an open key file says: the plain values the judges of
/// `pigeon-platform` read, so a test reaches each half of a rule with no second
/// user on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFileFacts {
    /// The descriptor is a regular file (not a pipe, a device or a directory).
    pub is_regular: bool,
    /// The user id that owns the file.
    pub owner: u32,
    /// The permission, set-id and sticky bits (`st_mode & 0o7777`).
    pub mode: u32,
    /// The number of names of the file (hard links).
    pub links: u64,
    /// The length in bytes.
    pub len: u64,
}

/// Opens the key file at `path` for reading, as the module documentation
/// states: the open never follows a final link, never blocks and never leaves
/// the descriptor to a child process.
///
/// # Errors
///
/// The open failed; the error keeps the operating-system error number
/// (`ENOENT` for a missing file, `ELOOP` for a link, also a dangling one,
/// `ENOTDIR`, `EACCES`, ...). [`io::ErrorKind::Unsupported`] off unix.
pub fn open_no_follow(path: &Path) -> io::Result<OpenedKeyFile> {
    open_file(path).map(|file| OpenedKeyFile { file })
}

#[cfg(unix)]
fn open_file(path: &Path) -> io::Result<File> {
    Ok(File::from(open(path, OPEN_KEY_FILE_FLAGS, Mode::empty())?))
}

impl OpenedKeyFile {
    /// The facts of the open descriptor, read now (`fstat`): the file a later
    /// swap of the path cannot change.
    ///
    /// # Errors
    ///
    /// The call failed; [`io::ErrorKind::Unsupported`] off unix.
    pub fn facts(&self) -> io::Result<KeyFileFacts> {
        facts_of(&self.file)
    }

    /// Fills `buffer` from the file: exactly `buffer.len()` bytes, straight
    /// into the caller's memory (a locked secret block), with no copy here.
    ///
    /// # Errors
    ///
    /// The read failed, or the file ended first ([`io::ErrorKind::UnexpectedEof`]).
    pub fn read_exact_into(&mut self, buffer: &mut [u8]) -> io::Result<()> {
        self.file.read_exact(buffer)
    }

    /// Whether the file holds one more byte at its read position: `false` at
    /// the end. The probe reads one byte into a local the caller never sees,
    /// so the caller can refuse a file longer than it asked for.
    ///
    /// # Errors
    ///
    /// The read failed.
    pub fn read_one_more(&mut self) -> io::Result<bool> {
        let mut probe = [0_u8; 1];
        match self.file.read_exact(&mut probe) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Reads at most `max_len` bytes from the read position: a file of public
    /// or sealed bytes, never a plaintext secret (the caller's block takes
    /// those through [`OpenedKeyFile::read_exact_into`]).
    ///
    /// # Errors
    ///
    /// The read failed.
    pub fn read_at_most(&mut self, max_len: usize) -> io::Result<Vec<u8>> {
        let cap = u64::try_from(max_len).unwrap_or(u64::MAX);
        let mut bytes = Vec::new();
        (&mut self.file).take(cap).read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// The descriptor itself, borrowed: the caller judges facts of this file that
/// `fstat` does not report (the extended ACL on macOS) on the same descriptor.
/// A borrow neither reopens the file nor outlives it.
#[cfg(unix)]
impl std::os::fd::AsFd for OpenedKeyFile {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.file)
    }
}

#[cfg(unix)]
fn facts_of(file: &File) -> io::Result<KeyFileFacts> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = file.metadata()?;
    Ok(KeyFileFacts {
        is_regular: metadata.file_type().is_file(),
        owner: metadata.uid(),
        mode: metadata.mode() & PERMISSION_BITS,
        links: metadata.nlink(),
        len: metadata.len(),
    })
}

#[cfg(test)]
mod tests;
