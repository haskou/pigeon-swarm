// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the owner and the access list of a file or directory into typed values, for
//! [`crate::owner::judge`]. The helpers that copy a SID and name the current user are in the
//! parent module, shared with the creation side.

use core::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce,
    GetAclInformation, GetSecurityDescriptorControl, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
};

use super::super::wide::path_to_wide;
use super::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, LocalAllocation, MAXIMUM_SID_LENGTH,
    SID_OFFSET_IN_ENTRY, copy_sid, current_user, error_of_status, invalid,
};
use crate::owner::{AccessEntry, Dacl, ObjectSecurity, Sid, Verdict, judge};

/// Whether the descriptor has `SE_DACL_PROTECTED`.
fn descriptor_is_protected(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<bool> {
    let (mut control, mut revision) = (0_u16, 0_u32);
    // SAFETY: `descriptor` is a descriptor the system returned and still owns, and both out
    // values are live.
    let read =
        unsafe { GetSecurityDescriptorControl(descriptor, &raw mut control, &raw mut revision) };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(control & SE_DACL_PROTECTED != 0)
}

/// The entries of `dacl`.
fn read_entries(dacl: *mut ACL) -> io::Result<Vec<AccessEntry>> {
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let info_size = u32::try_from(size_of::<ACL_SIZE_INFORMATION>())
        .map_err(|_| invalid("a structure size"))?;
    // SAFETY: `dacl` is a valid list, and `info` is a live structure of `info_size` bytes.
    let read = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast::<c_void>(),
            info_size,
            AclSizeInformation,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    (0..info.AceCount)
        .map(|index| read_entry(dacl, index))
        .collect()
}

/// The entry at `index`, parsed byte by byte so no structure is cast from the list.
fn read_entry(dacl: *mut ACL, index: u32) -> io::Result<AccessEntry> {
    let mut entry: *mut c_void = ptr::null_mut();
    // SAFETY: `dacl` is a valid list, `index` is below its entry count, and `entry` is a
    // live out value.
    let got = unsafe { GetAce(dacl, index, &raw mut entry) };
    if got == 0 {
        return Err(io::Error::last_os_error());
    }
    let start = entry.cast::<u8>();
    let mut header = [0_u8; 4];
    // SAFETY: an entry is at least its 4-byte header; `header` is a live buffer of 4 bytes.
    unsafe { ptr::copy_nonoverlapping(start, header.as_mut_ptr(), header.len()) };
    let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
    match header[0] {
        ACCESS_ALLOWED_ACE_TYPE => Ok(AccessEntry::Allow {
            trustee: entry_sid(start, size)?,
        }),
        ACCESS_DENIED_ACE_TYPE => Ok(AccessEntry::Deny {
            trustee: entry_sid(start, size)?,
        }),
        _ => Ok(AccessEntry::Unsupported),
    }
}

/// The SID of an allow or deny entry that starts at `start` and is `size` bytes long.
fn entry_sid(start: *const u8, size: usize) -> io::Result<Sid> {
    let room = size
        .checked_sub(SID_OFFSET_IN_ENTRY)
        .ok_or_else(|| invalid("an access entry shorter than its fixed part"))?;
    copy_sid(start.wrapping_add(SID_OFFSET_IN_ENTRY), room)
}

/// The security that the system returned, read out into typed values. `descriptor` owns the
/// memory `owner` and `dacl` point into and is kept alive by the caller.
fn security_from_raw(
    owner: PSID,
    dacl: *mut ACL,
    descriptor: &LocalAllocation,
) -> io::Result<ObjectSecurity> {
    let owner = copy_sid(owner.cast::<u8>(), MAXIMUM_SID_LENGTH)?;
    let protected = descriptor_is_protected(descriptor.0)?;
    let dacl = if dacl.is_null() {
        None
    } else {
        Some(Dacl {
            protected,
            entries: read_entries(dacl)?,
        })
    };
    Ok(ObjectSecurity { owner, dacl })
}

/// Reads the owner and DACL of the file or directory `path` and judges them.
///
/// # Errors
/// The `io::Error` of the failing call (`NotFound` for a missing path), or `InvalidData`
/// when the system returns a SID or an entry the layout check refuses.
pub fn verdict_of_path(path: &Path) -> io::Result<Verdict> {
    Ok(judge(&security_of_path(path)?, &current_user()?))
}

/// The owner and DACL of `path`, read out into typed values (the input of
/// [`verdict_of_path`]).
///
/// # Errors
/// As [`verdict_of_path`].
pub(super) fn security_of_path(path: &Path) -> io::Result<ObjectSecurity> {
    let wide = path_to_wide(path)?;
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated and alive; the three out values are live; the null
    // group and audit-list pointers mean "not wanted".
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(error_of_status(status));
    }
    let descriptor = LocalAllocation(descriptor);
    security_from_raw(owner, dacl, &descriptor)
}

/// Like [`verdict_of_path`] for a file that is already open: the answer is about the file
/// the handle names, so a path swapped after the open cannot change it.
///
/// # Errors
/// As [`verdict_of_path`].
pub fn verdict_of_file(file: &File) -> io::Result<Verdict> {
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `file` keeps its handle valid for the call; the three out values are live; the
    // null group and audit-list pointers mean "not wanted".
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(error_of_status(status));
    }
    let descriptor = LocalAllocation(descriptor);
    let security = security_from_raw(owner, dacl, &descriptor)?;
    Ok(judge(&security, &current_user()?))
}
