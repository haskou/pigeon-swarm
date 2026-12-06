// SPDX-License-Identifier: AGPL-3.0-only
//! The extended access control list of a profile file and of its directory (macOS).
//!
//! On macOS the mode bits do not decide access alone: an "allow" entry of the extended list grants
//! what it names whatever the bits say, and a file created in a directory whose list has an
//! inheritable entry carries a copy of it from its first moment (measured on macOS 27.2: a 0600
//! file created in a directory with `everyone allow read,file_inherit` is readable by every user).
//! `SQLite` creates its `-journal` itself and gets the same entry. So, on macOS (ADR 0008 section
//! 2.10):
//! 1. a file is owner-only only when, besides the bits and a volume that keeps owners, the list of
//!    the OPEN file has no "allow" entry and no entry of an unknown kind ([`grants_access`]); a
//!    list that cannot be read is an error, never "owner-only". The read of a key file, a locator
//!    or the attempt list (module `read`) and the check of a profile file by its path refuse such
//!    an entry outright: only wide mode bits are reported and set back;
//! 2. the directory a profile file is created in, and every directory above it, must have no
//!    such entry either ([`directory_grants_access`], read on a descriptor of the directory, by
//!    the walk of module `directory`, which also requires the directory to be the user's own, so
//!    that only the user or root can add an entry later): an entry that never arrives needs no
//!    removal, and no file `SQLite` creates inherits one;
//! 3. every file the platform creates, and the lock sidecar, loses every entry right after the
//!    open, and a list that is still there then is an error ([`clear_and_verify`]): defence in
//!    depth for an entry the user adds to the directory after the check and for an inherited
//!    "deny" entry that would lock the owner out.
//!
//! The calls are those of `pigeon_darwin::acl`. Linux and Android keep no such list beside the
//! bits that a 0600 file could widen (a POSIX list is masked by the group bits, which 0600
//! clears): the checks answer "nothing granted" there. Every other unix target answers
//! `Unsupported` (fail closed; no profile is created there, `crate::target_gate`). Off unix the
//! owner-only judgement is the platform's own (module `off_unix`), and these checks add nothing.
//! Notes: ADR 0008 section 2.10.2, `key_files/acl.rs`.

#[cfg(target_os = "macos")]
use std::fs::File;
#[cfg(any(test, target_os = "macos"))]
use std::io;
#[cfg(target_os = "macos")]
use std::path::Path;

/// The refusal of a profile directory whose list grants access: no path, no secret.
#[cfg(any(test, unix))]
pub(crate) const GRANTING_DIRECTORY: &str = "the directory gives another user access through an access control entry (`ls -le` shows it, `chmod -N` removes it)";

/// The refusal of a file whose list is still there after it was cleared.
#[cfg(any(test, target_os = "macos"))]
const ENTRY_REMAINS: &str = "an access control entry could not be removed";

/// The refusal of a directory whose descriptor is not the directory its name showed a moment
/// before (the name was changed in between).
#[cfg(any(test, target_os = "macos"))]
const DIRECTORY_CHANGED: &str =
    "a directory in the path of the profile changed while it was judged";

/// The refusal of a path that names no regular file, before it is opened (a FIFO would block the
/// open).
#[cfg(any(test, target_os = "macos"))]
const NOT_A_REGULAR_FILE: &str = "not a regular file";

/// The refusal a verdict gives: a verdict that could not be reached stays its error, a list that
/// grants access is [`io::ErrorKind::PermissionDenied`] with `text`, and only a list that grants
/// nothing passes.
#[cfg(any(test, target_os = "macos"))]
fn refuse_granting(verdict: io::Result<bool>, text: &'static str) -> io::Result<()> {
    if verdict? {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, text))
    } else {
        Ok(())
    }
}

/// The refusal of a list that is still there after it was cleared: `true` (entries remain) is
/// [`io::ErrorKind::PermissionDenied`].
#[cfg(any(test, target_os = "macos"))]
fn refuse_remaining(remaining: io::Result<bool>) -> io::Result<()> {
    refuse_granting(remaining, ENTRY_REMAINS)
}

/// The refusal of a descriptor that is not the directory its name showed: `same` is whether the
/// device and inode of both agree.
#[cfg(any(test, target_os = "macos"))]
fn refuse_changed(same: bool) -> io::Result<()> {
    if same {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            DIRECTORY_CHANGED,
        ))
    }
}

/// The refusal of a path that is not a regular file.
#[cfg(any(test, target_os = "macos"))]
fn refuse_irregular(is_regular_file: bool) -> io::Result<()> {
    if is_regular_file {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            NOT_A_REGULAR_FILE,
        ))
    }
}

/// Whether the extended list of the open `file` may grant access: an "allow" entry, whoever it
/// names, or an entry of an unknown kind. A "deny" entry never widens access.
///
/// # Errors
///
/// The list cannot be read (any error but "no list").
#[cfg(target_os = "macos")]
pub(crate) fn grants_access(file: &File) -> io::Result<bool> {
    use std::os::fd::AsFd as _;
    pigeon_darwin::acl::read(file.as_fd()).map(|list| list.grants_access())
}

/// Whether the extended list of the directory `path` may grant access (any "allow" entry,
/// inheritable or not, or an entry of an unknown kind), read on a descriptor opened read-only.
/// `named` is the `lstat` of `path` the caller judged: a descriptor of another directory (the
/// name was changed in between) is refused.
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] when the descriptor is not the directory of `named`; the
/// error of the open or of the read otherwise.
#[cfg(target_os = "macos")]
pub(crate) fn directory_grants_access(path: &Path, named: &std::fs::Metadata) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let directory = File::open(path)?;
    let opened = directory.metadata()?;
    refuse_changed(opened.dev() == named.dev() && opened.ino() == named.ino())?;
    grants_access(&directory)
}

/// Removes every entry of the extended list of the open `file` and reads the list again: any
/// entry left is an error.
///
/// # Errors
///
/// The list cannot be cleared or read, or [`io::ErrorKind::PermissionDenied`] when an entry is
/// left.
#[cfg(target_os = "macos")]
pub(crate) fn clear_and_verify(file: &File) -> io::Result<()> {
    use std::os::fd::AsFd as _;
    pigeon_darwin::acl::clear(file.as_fd())?;
    refuse_remaining(pigeon_darwin::acl::read(file.as_fd()).map(|list| !list.entries().is_empty()))
}

/// The file `path` names, opened read-only so that its owner-only judgement (bits, volume, list)
/// is made on one descriptor; links are followed, as `fs::metadata` follows them. `None` where the
/// platform judges the path itself.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] when `path` names no regular file (checked before the open, so a
/// FIFO is never opened); the error of the metadata read or of the open otherwise.
#[cfg(target_os = "macos")]
pub(crate) fn open_to_judge(path: &Path) -> io::Result<Option<File>> {
    refuse_irregular(std::fs::metadata(path)?.is_file())?;
    File::open(path).map(Some)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use no_list::directory_grants_access;
#[cfg(any(target_os = "linux", target_os = "android", not(unix)))]
pub(crate) use no_list::{clear_and_verify, grants_access, open_to_judge};

#[cfg(all(
    unix,
    not(any(target_os = "macos", target_os = "linux", target_os = "android"))
))]
pub(crate) use unread::{clear_and_verify, directory_grants_access, grants_access, open_to_judge};

/// The answers of a target that keeps no extended list a 0600 file could be widened by (Linux and
/// Android) and of a target off unix, where the owner-only judgement is the platform's own (module
/// `off_unix`) and these checks add nothing. Compiled in every test build, so each answer is
/// tested on every host, not only on the target that uses it.
#[cfg(any(test, target_os = "linux", target_os = "android", not(unix)))]
pub(crate) mod no_list {
    use std::fs::File;
    use std::io;
    use std::path::Path;

    /// No extended list widens a 0600 file.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "one fallible signature on every platform: a macOS list can fail to read"
    )]
    pub(crate) fn grants_access(_file: &File) -> io::Result<bool> {
        Ok(false)
    }

    /// No extended list widens a directory beyond its bits (Linux and Android; off unix no
    /// directory is judged, module `directory`).
    #[cfg(any(test, unix))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "one fallible signature on every platform: a macOS list can fail to read"
    )]
    pub(crate) fn directory_grants_access(
        _path: &Path,
        _named: &std::fs::Metadata,
    ) -> io::Result<bool> {
        Ok(false)
    }

    /// Nothing to clear.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "one fallible signature on every platform: a macOS list can fail to clear"
    )]
    pub(crate) fn clear_and_verify(_file: &File) -> io::Result<()> {
        Ok(())
    }

    /// The path is judged as it is.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "one fallible signature on every platform: a macOS path can be refused"
    )]
    pub(crate) fn open_to_judge(_path: &Path) -> io::Result<Option<File>> {
        Ok(None)
    }
}

/// The answers of a unix target whose list this crate does not read: no answer, ever (fail
/// closed). Compiled in every test build, so each refusal is tested on every host.
#[cfg(any(
    test,
    all(
        unix,
        not(any(target_os = "macos", target_os = "linux", target_os = "android"))
    )
))]
pub(crate) mod unread {
    use std::fs::File;
    use std::io;
    use std::path::Path;

    /// The text of the refusal: no path, no secret.
    pub(crate) const LIST_NOT_READ: &str = "the access control list of this platform is not read";

    /// The one refusal of this target.
    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, LIST_NOT_READ)
    }

    /// No answer.
    pub(crate) fn grants_access(_file: &File) -> io::Result<bool> {
        Err(unsupported())
    }

    /// No answer.
    pub(crate) fn directory_grants_access(
        _path: &Path,
        _named: &std::fs::Metadata,
    ) -> io::Result<bool> {
        Err(unsupported())
    }

    /// No answer.
    pub(crate) fn clear_and_verify(_file: &File) -> io::Result<()> {
        Err(unsupported())
    }

    /// No answer.
    pub(crate) fn open_to_judge(_path: &Path) -> io::Result<Option<File>> {
        Err(unsupported())
    }
}

#[cfg(test)]
pub(crate) mod tests;
