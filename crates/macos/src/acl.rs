// SPDX-License-Identifier: AGPL-3.0-only
//! What the extended ACL of one file or folder holds, read through an open descriptor or a
//! path that is never followed (ADR 0004 section 15). macOS checks these entries before the
//! mode bits, so an allow entry grants access whatever the mode says.
//!
//! The answer is a kind, never a list: no entry beyond its tag is parsed (no qualifier, no
//! UUID, no permission set, no flag), so an inherited or inherit-only allow entry is an allow
//! entry. The fold reads at most [`MAX_ENTRIES`] entries and fails closed on an unknown tag
//! or a failed entry read. The caller decides which kinds pass. On macOS the reads are
//! `extended_acl_of_descriptor` and `extended_acl_of_path_no_follow`, and
//! `clear_extended_acl_of_descriptor` removes every entry.

/// The most entries a macOS ACL holds (`ACL_MAX_ENTRIES`, `sys/acl.h`).
pub const MAX_ENTRIES: usize = 128;

/// The tag of an allow entry (`ACL_EXTENDED_ALLOW`, `sys/acl.h`).
pub const TAG_EXTENDED_ALLOW: i32 = 1;

/// The tag of a deny entry (`ACL_EXTENDED_DENY`, `sys/acl.h`).
pub const TAG_EXTENDED_DENY: i32 = 2;

/// The `errno` of a descriptor read that finds no extended ACL (`ENOENT`, `sys/errno.h`).
pub const ERRNO_NO_EXTENDED_ACL: i32 = 2;

/// The kind of extended ACL a file or folder carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclVerdict {
    /// No extended ACL, or one without entries.
    NoExtendedAcl,
    /// Deny entries only, such as the `everyone deny delete` that macOS puts on a home folder.
    DenyOnly,
    /// At least one allow entry, for any principal, explicit or inherited.
    GrantsAccess,
}

/// Why the extended ACL could not be read; every one is a refusal for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclError {
    /// A read or a clear failed with this `errno` value.
    Os(i32),
    /// An entry has a tag that is neither allow nor deny.
    UnknownTag(i32),
    /// The ACL has more than [`MAX_ENTRIES`] entries.
    TooManyEntries,
    /// The path holds a NUL byte, so no C string names it.
    PathHasNul,
}

/// The kind of an ACL from the tags of its entries, in order; an entry that could not be read
/// is its error. Stops at the first allow entry and reads at most one item past
/// [`MAX_ENTRIES`].
///
/// # Errors
///
/// [`AclError::UnknownTag`], [`AclError::TooManyEntries`], or the error of an entry.
pub fn verdict_of_tags<I>(tags: I) -> Result<AclVerdict, AclError>
where
    I: IntoIterator<Item = Result<i32, AclError>>,
{
    let mut verdict = AclVerdict::NoExtendedAcl;
    for (index, tag) in tags.into_iter().enumerate() {
        if index >= MAX_ENTRIES {
            return Err(AclError::TooManyEntries);
        }
        match tag? {
            TAG_EXTENDED_ALLOW => return Ok(AclVerdict::GrantsAccess),
            TAG_EXTENDED_DENY => verdict = AclVerdict::DenyOnly,
            unknown => return Err(AclError::UnknownTag(unknown)),
        }
    }
    Ok(verdict)
}

/// The answer to a descriptor read that returned no ACL, by its `errno`:
/// [`ERRNO_NO_EXTENDED_ACL`] means there is none, any other value is an error.
///
/// # Errors
///
/// [`AclError::Os`] for every `errno` but [`ERRNO_NO_EXTENDED_ACL`].
pub fn verdict_of_failed_read(errno: i32) -> Result<AclVerdict, AclError> {
    if errno == ERRNO_NO_EXTENDED_ACL {
        Ok(AclVerdict::NoExtendedAcl)
    } else {
        Err(AclError::Os(errno))
    }
}

#[cfg(target_os = "macos")]
pub use crate::sys::acl::{
    clear_extended_acl_of_descriptor, extended_acl_of_descriptor, extended_acl_of_path_no_follow,
};

#[cfg(test)]
mod tests;
