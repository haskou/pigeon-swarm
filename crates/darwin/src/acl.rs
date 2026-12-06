// SPDX-License-Identifier: AGPL-3.0-only
//! The extended access control list of an open file on macOS (ADR 0008 section 2.10).
//!
//! The mode bits do not decide access alone on macOS: an "allow" entry of the extended list
//! grants what it names whatever the bits say, and a file created in a directory whose list has
//! an inheritable entry carries a copy of it from its first moment (measured on macOS 27.2: a
//! 0600 file created in a directory with `everyone allow read,file_inherit` is readable by every
//! user). So "owner-only" needs the list too.
//!
//! The judgement is deliberately coarse: any "allow" entry, whoever it names (the owner
//! included), counts as granting, and so does an entry of a kind this crate does not know. A
//! "deny" entry never widens access. The qualifier and the permission set of an entry are not
//! read, which keeps the `unsafe` surface small and the answer conservative.
//!
//! [`read`] and [`clear`] work on an open descriptor, so the answer is about that file and not
//! about whatever a path names a moment later.

use std::io;

/// The most entries one list may hold (`ACL_MAX_ENTRIES` of the Darwin `sys/acl.h`); a list that
/// reports more is an error.
pub const MAX_ENTRIES: usize = 128;

/// `ENOENT` of the Darwin `errno.h`: the file has no extended list.
#[cfg(any(test, target_os = "macos"))]
const ENOENT: i32 = 2;

/// `EINVAL` of the Darwin `errno.h`: `acl_get_entry` has no next entry.
#[cfg(any(test, target_os = "macos"))]
const EINVAL: i32 = 22;

/// `ACL_EXTENDED_ALLOW` of the Darwin `sys/acl.h`.
#[cfg(any(test, target_os = "macos"))]
const ACL_EXTENDED_ALLOW: u32 = 1;

/// `ACL_EXTENDED_DENY` of the Darwin `sys/acl.h`.
#[cfg(any(test, target_os = "macos"))]
const ACL_EXTENDED_DENY: u32 = 2;

/// The kind of one entry of an extended list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryTag {
    /// The entry grants what it names.
    Allow,
    /// The entry refuses what it names.
    Deny,
    /// A tag this crate does not know, as the system reported it; judged as granting.
    Unknown(u32),
}

/// The entries of the extended list of one file, in the order the system reports them; empty
/// when the file has no list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtendedAcl {
    entries: Vec<EntryTag>,
}

impl ExtendedAcl {
    /// A list of these entries.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] when there are more than [`MAX_ENTRIES`].
    pub fn new(entries: Vec<EntryTag>) -> io::Result<Self> {
        if entries.len() > MAX_ENTRIES {
            return Err(too_many_entries());
        }
        Ok(Self { entries })
    }

    /// The entries, in the order the system reported them.
    #[must_use]
    pub fn entries(&self) -> &[EntryTag] {
        &self.entries
    }

    /// Whether any entry may grant access: an "allow" entry or one of an unknown kind. A list
    /// with only "deny" entries, or no list at all, grants nothing beyond the mode bits.
    #[must_use]
    pub fn grants_access(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| matches!(entry, EntryTag::Allow | EntryTag::Unknown(_)))
    }
}

/// The error of a list longer than [`MAX_ENTRIES`].
fn too_many_entries() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "an access control list reports more entries than the system allows",
    )
}

/// The kind of the raw tag `acl_get_tag_type` reported.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn tag_of(raw: u32) -> EntryTag {
    match raw {
        ACL_EXTENDED_ALLOW => EntryTag::Allow,
        ACL_EXTENDED_DENY => EntryTag::Deny,
        other => EntryTag::Unknown(other),
    }
}

/// What a failed `acl_get_fd_np` means: `ENOENT` is a file without a list (no entry), every
/// other error stays an error (fail closed).
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn read_failure(error: io::Error) -> io::Result<ExtendedAcl> {
    if error.raw_os_error() == Some(ENOENT) {
        Ok(ExtendedAcl::default())
    } else {
        Err(error)
    }
}

/// What a failed `acl_get_entry` means: `EINVAL` is the end of the list on Darwin, every other
/// error stays an error.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn end_of_entries(error: io::Error) -> io::Result<()> {
    if error.raw_os_error() == Some(EINVAL) {
        Ok(())
    } else {
        Err(error)
    }
}

/// Appends `tag` to `entries`, refusing a list that grows past [`MAX_ENTRIES`].
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn push_bounded(entries: &mut Vec<EntryTag>, tag: EntryTag) -> io::Result<()> {
    if entries.len() >= MAX_ENTRIES {
        return Err(too_many_entries());
    }
    entries.push(tag);
    Ok(())
}

/// The extended list of the open file `fd` (`acl_get_fd_np` with `ACL_TYPE_EXTENDED`); empty
/// when the file has none.
///
/// # Errors
///
/// Any failure of the system call but "no list", any failure while walking the entries, and a
/// list of more than [`MAX_ENTRIES`]: never an empty answer for a list that was not read.
#[cfg(target_os = "macos")]
pub fn read(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<ExtendedAcl> {
    crate::sys::acl::read(fd)
}

/// Removes every entry of the extended list of the open file `fd` (`acl_set_fd_np` with an empty
/// list). Works on a descriptor opened read-only; needs the caller to own the file.
///
/// # Errors
///
/// The empty list cannot be made, or the system refuses to set it (`EPERM` on a file of another
/// owner).
#[cfg(target_os = "macos")]
pub fn clear(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    crate::sys::acl::clear(fd)
}

#[cfg(test)]
mod tests;
