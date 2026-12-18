// SPDX-License-Identifier: AGPL-3.0-only
//! The extended ACL reads and the clear on macOS: `acl_get_fd_np`, `acl_get_link_np`,
//! `acl_get_entry`, `acl_get_tag_type`, `acl_init`, `acl_set_fd_np` and `acl_free` of
//! `sys/acl.h`, declared here and nowhere else (ADR 0004 section 15). They live in the C
//! library that every Rust program on macOS links. No permission set, qualifier or flag is
//! read: the tag of each entry is all that [`crate::acl::verdict_of_tags`] folds.
//!
//! Every ACL the system hands over is owned by `OwnedAcl`, which frees it once, on every
//! path; no pointer leaves this module.

use std::ffi::{CString, c_char, c_int, c_void};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::path::Path;
use std::ptr::{self, NonNull};

use crate::acl::{AclError, AclVerdict, verdict_of_failed_read, verdict_of_tags};

/// The object behind an `acl_t`.
#[repr(C)]
struct OpaqueAcl {
    _private: [u8; 0],
}

/// The object behind an `acl_entry_t`.
#[repr(C)]
struct OpaqueAclEntry {
    _private: [u8; 0],
}

/// `ACL_TYPE_EXTENDED` (`acl_type_t`, `sys/acl.h`): the macOS extended ACL.
const ACL_TYPE_EXTENDED: c_int = 0x100;
/// `ACL_FIRST_ENTRY` (`sys/acl.h`).
const ACL_FIRST_ENTRY: c_int = 0;
/// `ACL_NEXT_ENTRY` (`sys/acl.h`).
const ACL_NEXT_ENTRY: c_int = -1;

unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> *mut OpaqueAcl;
    fn acl_get_link_np(path: *const c_char, acl_type: c_int) -> *mut OpaqueAcl;
    fn acl_get_entry(
        acl: *mut OpaqueAcl,
        entry_id: c_int,
        entry: *mut *mut OpaqueAclEntry,
    ) -> c_int;
    fn acl_get_tag_type(entry: *mut OpaqueAclEntry, tag: *mut c_int) -> c_int;
    fn acl_init(count: c_int) -> *mut OpaqueAcl;
    fn acl_set_fd_np(fd: c_int, acl: *mut OpaqueAcl, acl_type: c_int) -> c_int;
    fn acl_free(object: *mut c_void) -> c_int;
}

/// An ACL that `acl_get_fd_np`, `acl_get_link_np` or `acl_init` returned; `acl_free` frees it
/// when it is dropped.
struct OwnedAcl(NonNull<OpaqueAcl>);

impl Drop for OwnedAcl {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful ACL call, is owned by this value alone
        // and is freed only here, once; nothing reads it afterwards.
        let _freed = unsafe { acl_free(self.0.as_ptr().cast::<c_void>()) };
    }
}

impl OwnedAcl {
    /// Takes the result of a call that returns an ACL; `None` when it returned none, and the
    /// caller then reads `errno` at once.
    fn from_call(acl: *mut OpaqueAcl) -> Option<Self> {
        NonNull::new(acl).map(Self)
    }

    /// The kind of this ACL, from the tags of its entries.
    fn verdict(&self) -> Result<AclVerdict, AclError> {
        let mut entry_id = ACL_FIRST_ENTRY;
        verdict_of_tags(std::iter::from_fn(|| {
            let tag = self.tag_of_entry(entry_id);
            entry_id = ACL_NEXT_ENTRY;
            tag
        }))
    }

    /// The tag of the entry `entry_id` names; `None` past the last entry, which
    /// `acl_get_entry` reports as `EINVAL` (Darwin `acl_entry.c`).
    fn tag_of_entry(&self, entry_id: c_int) -> Option<Result<i32, AclError>> {
        let mut entry: *mut OpaqueAclEntry = ptr::null_mut();
        // SAFETY: the ACL is alive and owned by `self`; `entry` is a valid place for the
        // pointer the call writes, which points into that ACL.
        let found = unsafe { acl_get_entry(self.0.as_ptr(), entry_id, &raw mut entry) };
        if found != 0 {
            let errno = last_errno();
            return (errno != libc::EINVAL).then_some(Err(AclError::Os(errno)));
        }
        let mut tag: c_int = 0;
        // SAFETY: `entry` was set by the successful call above and points into the ACL of
        // `self`, which is still alive; `tag` is a valid place for the tag the call writes.
        let read = unsafe { acl_get_tag_type(entry, &raw mut tag) };
        if read != 0 {
            return Some(Err(AclError::Os(last_errno())));
        }
        Some(Ok(tag))
    }
}

/// The `errno` of the call that just failed; `0` if the system gave none, which every caller
/// refuses like any other error.
fn last_errno() -> i32 {
    errno_of(&io::Error::last_os_error())
}

/// The `errno` of a failed call; `0` when it carries none.
fn errno_of(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

/// The kind of extended ACL of the file or folder open on `descriptor`.
///
/// # Errors
///
/// [`AclError`]: the read failed, an entry has an unknown tag, or there are too many entries.
pub fn extended_acl_of_descriptor(descriptor: BorrowedFd<'_>) -> Result<AclVerdict, AclError> {
    // SAFETY: the descriptor is open for the whole borrow; the call only reads it and returns
    // an ACL that `OwnedAcl` frees.
    let acl = unsafe { acl_get_fd_np(descriptor.as_raw_fd(), ACL_TYPE_EXTENDED) };
    match OwnedAcl::from_call(acl) {
        Some(acl) => acl.verdict(),
        None => verdict_of_failed_read(last_errno()),
    }
}

/// The kind of extended ACL of the object `path` names, a link itself when it is one; a
/// missing name is an error, never [`AclVerdict::NoExtendedAcl`].
///
/// # Errors
///
/// [`AclError`]: a NUL byte in `path`, a missing name, or the errors of
/// [`extended_acl_of_descriptor`].
pub fn extended_acl_of_path_no_follow(path: &Path) -> Result<AclVerdict, AclError> {
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    let name = CString::new(bytes).map_err(|_| AclError::PathHasNul)?;
    // SAFETY: `name` is a NUL-terminated string that lives until the end of this function;
    // the call only reads it and returns an ACL that `OwnedAcl` frees.
    let acl = unsafe { acl_get_link_np(name.as_ptr(), ACL_TYPE_EXTENDED) };
    let Some(acl) = OwnedAcl::from_call(acl) else {
        let errno = last_errno();
        // `ENOENT` also names a missing path: "no ACL" needs the name to be there.
        fs::symlink_metadata(path).map_err(|error| AclError::Os(errno_of(&error)))?;
        return verdict_of_failed_read(errno);
    };
    acl.verdict()
}

/// Removes every entry of the extended ACL of the file or folder open on `descriptor`.
///
/// # Errors
///
/// [`AclError::Os`]: the empty ACL could not be made or set.
pub fn clear_extended_acl_of_descriptor(descriptor: BorrowedFd<'_>) -> Result<(), AclError> {
    // SAFETY: the call takes no pointer and returns a new ACL that `OwnedAcl` frees.
    let empty = unsafe { acl_init(0) };
    let empty = OwnedAcl::from_call(empty).ok_or_else(|| AclError::Os(last_errno()))?;
    // SAFETY: the descriptor is open for the whole borrow and `empty` is a valid ACL owned
    // here; the call reads it and keeps no reference to it.
    let set = unsafe { acl_set_fd_np(descriptor.as_raw_fd(), empty.0.as_ptr(), ACL_TYPE_EXTENDED) };
    if set == 0 {
        Ok(())
    } else {
        Err(AclError::Os(last_errno()))
    }
}

#[cfg(test)]
mod tests;
