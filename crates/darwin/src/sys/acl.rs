// SPDX-License-Identifier: AGPL-3.0-only
//! `acl_get_fd_np`, `acl_get_entry`, `acl_get_tag_type`, `acl_init`, `acl_set_fd_np` and
//! `acl_free` of `libSystem`. Declared by hand from the macOS SDK's `usr/include/sys/acl.h`
//! (`libc` declares none of them): `acl_t` and `acl_entry_t` are opaque pointers, `acl_type_t`
//! and `acl_tag_t` are C enums (`unsigned int`), an entry id is an `int`.

use std::ffi::{c_int, c_uint, c_void};
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::ptr::{self, NonNull};

use crate::acl::{ExtendedAcl, end_of_entries, push_bounded, read_failure, tag_of};

/// The opaque list of `sys/acl.h` (`struct _acl`).
#[repr(C)]
struct Acl {
    _opaque: [u8; 0],
}

/// The opaque entry of `sys/acl.h` (`struct _acl_entry`).
#[repr(C)]
struct AclEntry {
    _opaque: [u8; 0],
}

/// `ACL_TYPE_EXTENDED` of `acl_type_t`.
const ACL_TYPE_EXTENDED: c_uint = 0x0000_0100;
/// `ACL_FIRST_ENTRY`: the entry id that starts a walk.
const ACL_FIRST_ENTRY: c_int = 0;
/// `ACL_NEXT_ENTRY`: the entry id that continues it.
const ACL_NEXT_ENTRY: c_int = -1;

unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_uint) -> *mut Acl;
    fn acl_get_entry(acl: *mut Acl, entry_id: c_int, entry: *mut *mut AclEntry) -> c_int;
    fn acl_get_tag_type(entry: *mut AclEntry, tag: *mut c_uint) -> c_int;
    fn acl_init(count: c_int) -> *mut Acl;
    fn acl_set_fd_np(fd: c_int, acl: *mut Acl, kind: c_uint) -> c_int;
    fn acl_free(object: *mut c_void) -> c_int;
}

/// A list the system allocated; freed exactly once, on drop.
struct OwnedAcl(NonNull<Acl>);

#[cfg(test)]
thread_local! {
    /// The lists this thread took ([`OwnedAcl::from_raw`]) and freed (its drop), so a test
    /// proves each list it caused is freed.
    pub(crate) static TAKEN_AND_FREED: std::cell::Cell<(usize, usize)> =
        const { std::cell::Cell::new((0, 0)) };
}

impl OwnedAcl {
    /// Takes ownership of `raw`, or reads `errno` when the call that returned it failed.
    fn from_raw(raw: *mut Acl) -> Result<Self, io::Error> {
        let owned = NonNull::new(raw)
            .map(Self)
            .ok_or_else(io::Error::last_os_error)?;
        #[cfg(test)]
        TAKEN_AND_FREED.with(|count| count.set((count.get().0 + 1, count.get().1)));
        Ok(owned)
    }

    fn as_ptr(&self) -> *mut Acl {
        self.0.as_ptr()
    }
}

impl Drop for OwnedAcl {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `acl_get_fd_np` or `acl_init`, which hand over an
        // allocation to be released with `acl_free`; this guard is its only owner and drops once.
        let _ = unsafe { acl_free(self.as_ptr().cast()) };
        #[cfg(test)]
        TAKEN_AND_FREED.with(|count| count.set((count.get().0, count.get().1 + 1)));
    }
}

pub(crate) fn read(fd: BorrowedFd<'_>) -> io::Result<ExtendedAcl> {
    // SAFETY: `fd` is an open descriptor for the duration of the call (`BorrowedFd`), and
    // `ACL_TYPE_EXTENDED` is a type the header defines; the result is checked for NULL below.
    let raw = unsafe { acl_get_fd_np(fd.as_raw_fd(), ACL_TYPE_EXTENDED) };
    let acl = match OwnedAcl::from_raw(raw) {
        Ok(acl) => acl,
        Err(error) => return read_failure(error),
    };
    let mut entries = Vec::new();
    let mut entry_id = ACL_FIRST_ENTRY;
    loop {
        let mut entry: *mut AclEntry = ptr::null_mut();
        // SAFETY: `acl` is a live list owned by the guard, and `entry` is a valid place for the
        // one pointer the call writes.
        let found = unsafe { acl_get_entry(acl.as_ptr(), entry_id, &raw mut entry) };
        if found != 0 {
            end_of_entries(io::Error::last_os_error())?;
            break;
        }
        if entry.is_null() {
            return Err(io::Error::other(
                "the system reported an entry it did not give",
            ));
        }
        entry_id = ACL_NEXT_ENTRY;
        let mut tag: c_uint = 0;
        // SAFETY: `entry` was just returned non-NULL by `acl_get_entry` for the list `acl`, which
        // is still alive; `tag` is a valid place for the one value the call writes.
        let read_tag = unsafe { acl_get_tag_type(entry, &raw mut tag) };
        if read_tag != 0 {
            return Err(io::Error::last_os_error());
        }
        push_bounded(&mut entries, tag_of(tag))?;
    }
    ExtendedAcl::new(entries)
}

pub(crate) fn clear(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `acl_init` takes a count and allocates; zero entries is a valid empty list. The
    // result is checked for NULL by `from_raw`.
    let empty = OwnedAcl::from_raw(unsafe { acl_init(0) })?;
    // SAFETY: `fd` is an open descriptor for the duration of the call (`BorrowedFd`), `empty` is
    // a live list owned by the guard, and `ACL_TYPE_EXTENDED` is a type the header defines.
    let set = unsafe { acl_set_fd_np(fd.as_raw_fd(), empty.as_ptr(), ACL_TYPE_EXTENDED) };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
