// SPDX-License-Identifier: AGPL-3.0-only
//! The bounded read of a key file, a locator or the attempt list (ADR 0008
//! section 2.10): the whole file, refused before any byte past the caller's
//! cap is read; the parent re-exports both items.
//!
//! The file is judged on the descriptor that is read, never by its name: it is
//! opened without following a link (`O_NOFOLLOW`) and without blocking on a
//! FIFO (`O_NONBLOCK`, cleared once the file is judged), and it must be a
//! regular file, on a volume that keeps the owner of its files (module
//! `volume`), and (macOS) without an access control entry that may grant
//! another user access (module `acl`). Each refusal fails the read: a copy of a
//! key file is an offline password-guessing target (threat model section
//! 2.16), so a file that may be shared is never read as if it were not. Wide
//! mode bits are no refusal here: the unlock reports them and sets them back
//! (`pigeon-store`, module `modes`). Off unix nothing is read (module
//! `off_unix`).

use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;

#[cfg(not(unix))]
use super::off_unix::open_to_read;

/// Why a key file could not be read.
#[derive(Debug)]
pub enum ReadError {
    /// The file does not exist.
    NotFound,
    /// The file is larger than the caller's cap; nothing past the cap was read.
    TooLarge,
    /// Any other I/O failure (permission, device), or a refusal of the file
    /// that was opened (see the module documentation).
    Io(io::Error),
}

/// The refusal of a name that is a link, or of a file that is no regular file:
/// no path.
pub(crate) const NOT_A_REGULAR_FILE: &str = "a file of the profile is not a regular file";

/// The refusal of a file whose access control list may grant another user
/// access (macOS): no path.
pub(crate) const GRANTING_FILE: &str = "a file of the profile gives another user access through an access control entry (`ls -le` shows it, `chmod -N` removes it)";

/// Reads `path` whole, refusing a file larger than `max_len` bytes before
/// reading past the cap (ADR 0008 section 2.10: 4096 for locators), and
/// refusing a file the judgement of the module documentation refuses.
///
/// # Errors
///
/// [`ReadError::NotFound`] when nothing is at `path`; [`ReadError::TooLarge`];
/// [`ReadError::Io`] with [`io::ErrorKind::InvalidInput`] for a link or a name
/// that is no regular file, [`io::ErrorKind::Unsupported`] for a volume that
/// keeps no owner, [`io::ErrorKind::PermissionDenied`] for an access control
/// entry that may grant access, or any other I/O failure.
pub fn read_bounded(path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
    let file = open_judged(path).map_err(read_error_of)?;
    read_capped(file, max_len)
}

/// Reads `path` whole under the cap, links followed and nothing judged: only
/// for the values of sysfs and procfs the Linux volume judgement reads itself
/// (module `volume`), which the judgement of [`read_bounded`] would refuse.
#[cfg(any(test, target_os = "linux"))]
#[cfg_attr(
    all(test, not(unix)),
    expect(
        dead_code,
        reason = "the test build off unix compiles the Linux judgement, whose readers run only on unix"
    )
)]
pub(crate) fn read_bounded_unjudged(path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
    let file = File::open(path).map_err(read_error_of)?;
    read_capped(file, max_len)
}

/// The read error of a failed open: only an absence is [`ReadError::NotFound`].
fn read_error_of(error: io::Error) -> ReadError {
    match error.kind() {
        io::ErrorKind::NotFound => ReadError::NotFound,
        _ => ReadError::Io(error),
    }
}

/// Reads `file` whole, refusing it once more than `max_len` bytes were read.
fn read_capped(file: File, max_len: usize) -> Result<Vec<u8>, ReadError> {
    let cap = u64::try_from(max_len).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(cap)
        .read_to_end(&mut bytes)
        .map_err(ReadError::Io)?;
    if bytes.len() > max_len {
        return Err(ReadError::TooLarge);
    }
    Ok(bytes)
}

/// Opens `path` for reading, never through a link, and judges the descriptor
/// (module documentation); then reads on it block as usual.
///
/// # Errors
///
/// The error of the open; the refusal of [`judge_opened`]; the error of a
/// metadata, volume or list read.
pub(crate) fn open_judged(path: &Path) -> io::Result<File> {
    let file = open_to_read(path)?;
    judge_opened(
        file.metadata()?.is_file(),
        || super::volume::refuse_ownerless_volume_of(&file),
        || super::acl::grants_access(&file),
    )?;
    clear_non_blocking(&file)?;
    Ok(file)
}

/// The judgement of an opened file on its answers, so every clause is tested on
/// every host: a regular file, then its volume, then its access control list.
/// A clause is asked only once the one before it passed.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a file that is no regular file; the
/// refusal or error of `volume`; [`io::ErrorKind::PermissionDenied`] when
/// `grants` answers `true`, its error when it has none.
fn judge_opened(
    is_regular_file: bool,
    volume: impl FnOnce() -> io::Result<()>,
    grants: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    if !is_regular_file {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            NOT_A_REGULAR_FILE,
        ));
    }
    volume()?;
    if grants()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            GRANTING_FILE,
        ));
    }
    Ok(())
}

/// Opens `path` read-only with `O_NOFOLLOW` and `O_NONBLOCK`: a link in its
/// place is refused by the kernel (`ELOOP`, answered as a file that is no
/// regular file), and a FIFO does not block the open.
#[cfg(unix)]
fn open_to_read(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).custom_flags(
        // `union`, not `|`: the two flags share no bit, so `^` would be the same
        // value and no test could tell the two apart.
        rustix::fs::OFlags::NOFOLLOW
            .union(rustix::fs::OFlags::NONBLOCK)
            .bits()
            .cast_signed(),
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "the one opener of a file of the profile for reading: never through a link, never blocking on a FIFO, judged on the descriptor"
    )]
    let opened = options.open(path);
    opened.map_err(refuse_link)
}

/// The answer of an open that met a link (`ELOOP`): a fixed refusal, no path.
/// Any other error stays its error.
#[cfg(unix)]
fn refuse_link(error: io::Error) -> io::Error {
    if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
        io::Error::new(io::ErrorKind::InvalidInput, NOT_A_REGULAR_FILE)
    } else {
        error
    }
}

/// Clears `O_NONBLOCK` on the judged descriptor, so its reads are the plain
/// reads of a regular file.
#[cfg(unix)]
fn clear_non_blocking(file: &File) -> io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(file)?;
    rustix::fs::fcntl_setfl(file, flags - rustix::fs::OFlags::NONBLOCK)?;
    Ok(())
}

/// Off unix nothing is opened ([`open_to_read`] refuses), so nothing is cleared.
#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "one fallible signature on every platform: a unix descriptor can fail to change"
)]
fn clear_non_blocking(_file: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests;
