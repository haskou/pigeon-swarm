// SPDX-License-Identifier: AGPL-3.0-only
//! Owner-only files and directories on Windows: creation with the owner-only descriptor,
//! restriction of an existing object, and reading its security for [`crate::owner::judge`].
//! What owner-only means is in [`crate::owner`].

use core::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::wide::{last_error_code, path_to_wide, text_to_wide};
use crate::owner::{ObjectKind, Sid, owner_only_sddl};

mod verdict;

pub use verdict::{verdict_of_file, verdict_of_path};

#[cfg(test)]
mod tests;

/// `ACCESS_ALLOWED_ACE_TYPE` of `winnt.h`.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// `ACCESS_DENIED_ACE_TYPE` of `winnt.h`.
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// Bytes of an access-control entry before its SID: the 4-byte header and the 4-byte mask
/// (`ACCESS_ALLOWED_ACE` and `ACCESS_DENIED_ACE` have the same layout).
const SID_OFFSET_IN_ENTRY: usize = 8;
/// The shortest SID: the 8-byte header with no sub-authority.
const MINIMUM_SID_LENGTH: usize = 8;
/// The longest SID: 8 bytes and 15 sub-authorities of 4 bytes.
const MAXIMUM_SID_LENGTH: usize = 8 + 4 * 15;

/// What `create_owner_only_file` does when the file already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateMode {
    /// Create a new file; an existing one fails with `io::ErrorKind::AlreadyExists`.
    CreateNew,
    /// Open the file, creating it when it does not exist. Only a file this call creates
    /// gets the owner-only list: an existing file keeps its own, so the caller reads it
    /// with [`verdict_of_file`] before trusting it.
    OpenOrCreate,
}

/// Memory that the system allocated for the caller with `LocalAlloc`, freed on drop.
struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a system call that documents `LocalFree` as the
            // way to release it, and this value is its only owner.
            let _ = unsafe { LocalFree(self.0) };
        }
    }
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn error_of_status(status: u32) -> io::Error {
    i32::try_from(status).map_or_else(
        |_| io::Error::other("system error code out of range"),
        io::Error::from_raw_os_error,
    )
}

/// Copies the SID at `pointer`, which the system handed over, into a validated [`Sid`].
/// It reads the sub-authority count first and then exactly the bytes that count implies,
/// at most `limit`, so a damaged header cannot make it read far.
fn copy_sid(pointer: *const u8, limit: usize) -> io::Result<Sid> {
    if pointer.is_null() {
        return Err(invalid("a null SID"));
    }
    // The count byte is read next: the container must hold at least the 8-byte header.
    if limit < MINIMUM_SID_LENGTH {
        return Err(invalid("a SID container shorter than a SID header"));
    }
    let count_pointer = pointer.wrapping_add(1);
    // SAFETY: `limit` is at least 8 (checked above) and bounds the readable container that
    // starts at `pointer`, so the second byte is readable.
    let count = unsafe { count_pointer.read() };
    let length = MINIMUM_SID_LENGTH + 4 * usize::from(count);
    if usize::from(count) > 15 || length > limit.min(MAXIMUM_SID_LENGTH) {
        return Err(invalid("a SID longer than its container"));
    }
    let mut bytes = vec![0_u8; length];
    // SAFETY: the count says the SID has `length` bytes from `pointer`, and `limit` bounds
    // the container that holds them; `bytes` is a live buffer of `length` bytes that does
    // not overlap the source.
    unsafe { ptr::copy_nonoverlapping(pointer, bytes.as_mut_ptr(), length) };
    Sid::from_bytes(&bytes)
        .map_err(|malformed| io::Error::new(io::ErrorKind::InvalidData, malformed))
}

/// The user of the token of the current process.
fn current_user() -> io::Result<Sid> {
    // SAFETY: `GetCurrentProcess` takes no argument and returns a pseudo handle.
    let process = unsafe { GetCurrentProcess() };
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `process` is the pseudo handle of this process and `token` is a live out value.
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a handle that `OpenProcessToken` just returned and that nothing
    // else owns; `OwnedHandle` closes it.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let handle: HANDLE = token.as_raw_handle();
    let mut needed = 0_u32;
    // SAFETY: the size probe of `GetTokenInformation`: a null buffer of length zero, and a
    // live out value for the size.
    let probe =
        unsafe { GetTokenInformation(handle, TokenUser, ptr::null_mut(), 0, &raw mut needed) };
    if probe != 0 {
        return Err(io::Error::other("the size probe of the token succeeded"));
    }
    match last_error_code() {
        ERROR_INSUFFICIENT_BUFFER => {}
        other => return Err(error_of_status(other)),
    }
    let words = usize::try_from(needed)
        .map_err(|_| invalid("a token size"))?
        .div_ceil(8);
    let mut buffer = vec![0_u64; words];
    // SAFETY: `buffer` is a live, 8-byte-aligned buffer of at least `needed` bytes, and the
    // size out value is live.
    let read = unsafe {
        GetTokenInformation(
            handle,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            needed,
            &raw mut needed,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so the start of `buffer`, which is aligned for it, holds a
    // `TOKEN_USER`.
    let user = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read() };
    copy_sid(user.User.Sid.cast::<u8>(), MAXIMUM_SID_LENGTH)
}

/// The security descriptor that [`owner_only_sddl`] describes for the current user and `kind`.
fn owner_only_descriptor(kind: ObjectKind) -> io::Result<LocalAllocation> {
    let sddl = text_to_wide(&owner_only_sddl(&current_user()?, kind))?;
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated and alive, `descriptor` is a live out value, and the
    // size out pointer may be null.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(descriptor))
}

/// The DACL inside `descriptor`, which must have one.
fn descriptor_dacl(descriptor: &LocalAllocation) -> io::Result<*mut ACL> {
    let (mut present, mut defaulted) = (0_i32, 0_i32);
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `descriptor` holds a descriptor the system built and the three out values are
    // live.
    let found = unsafe {
        GetSecurityDescriptorDacl(
            descriptor.0,
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        )
    };
    if found == 0 {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(invalid("a descriptor without a DACL"));
    }
    Ok(dacl)
}

/// Rewrites the DACL of the existing file or directory `path` to the owner-only list of
/// `kind`, protected from inheritance. The caller says which kind `path` is, so the list is
/// the one [`owner_only_sddl`] builds for it: for a directory the entry is inherited, and
/// the system re-applies it to the children that already exist (each child keeps access for
/// the owner through the inherited entry; without it the children would end with an empty
/// list and lock the owner out). The owner is not changed: an object another account owns
/// is restricted but still judged [`crate::owner::Refusal::NotOwnedByCurrentUser`].
///
/// # Errors
/// The `io::Error` of the failing call; `NotFound` when `path` does not exist.
pub fn restrict_to_owner(path: &Path, kind: ObjectKind) -> io::Result<()> {
    let descriptor = owner_only_descriptor(kind)?;
    let dacl = descriptor_dacl(&descriptor)?;
    let wide = path_to_wide(path)?;
    // SAFETY: `wide` is NUL-terminated and alive, `dacl` points into `descriptor`, which
    // outlives the call, and the null owner, group and audit list mean "unchanged".
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(error_of_status(status))
    }
}

/// The attributes that give a new object the owner-only descriptor.
fn attributes_for(descriptor: &LocalAllocation) -> io::Result<SECURITY_ATTRIBUTES> {
    Ok(SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| invalid("a structure size"))?,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    })
}

/// Creates (or opens, see [`CreateMode`]) the file `path` for reading and writing with the
/// owner-only descriptor given at creation, so the new file never has the inherited,
/// wider list of its folder, not even for an instant. The handle shares the file for
/// reading, writing and deleting, like `std::fs::File`.
///
/// # Errors
/// The `io::Error` of the failing call: `AlreadyExists` for [`CreateMode::CreateNew`] on an
/// existing file, `NotFound` when the folder does not exist.
pub fn create_owner_only_file(path: &Path, mode: CreateMode) -> io::Result<File> {
    let descriptor = owner_only_descriptor(ObjectKind::File)?;
    let attributes = attributes_for(&descriptor)?;
    let wide = path_to_wide(path)?;
    let disposition = match mode {
        CreateMode::CreateNew => CREATE_NEW,
        CreateMode::OpenOrCreate => OPEN_ALWAYS,
    };
    // SAFETY: `wide` is NUL-terminated and alive, `attributes` is a live structure whose
    // descriptor pointer stays valid until `descriptor` is dropped after the call, and the
    // null template handle means none.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &raw const attributes,
            disposition,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid file handle that `CreateFileW` just returned and nothing
    // else owns; `OwnedHandle` closes it, and `File` takes it over.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

/// Creates the directory `path` (its parent must exist) with the owner-only descriptor given
/// at creation, inheritable so that everything created inside it starts owner-only too. A
/// directory that exists fails with `io::ErrorKind::AlreadyExists`.
///
/// # Errors
/// The `io::Error` of the failing call.
pub fn create_owner_only_directory(path: &Path) -> io::Result<()> {
    let descriptor = owner_only_descriptor(ObjectKind::Directory)?;
    let attributes = attributes_for(&descriptor)?;
    let wide = path_to_wide(path)?;
    // SAFETY: as for the file: `wide` and `attributes` are live and valid for the call, and
    // `descriptor` outlives it.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &raw const attributes) };
    if created == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
