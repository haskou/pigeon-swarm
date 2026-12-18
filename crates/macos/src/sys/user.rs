// SPDX-License-Identifier: AGPL-3.0-only
//! `home_of_effective_user` on macOS: `geteuid`, then `getpwuid_r` into a buffer this function
//! owns.

use std::ffi::{CStr, OsStr, c_char};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::ptr;

use crate::user::PasswordEntryError;

/// The first buffer size, and the most this function grows the buffer to on `ERANGE`.
const FIRST_BUFFER: usize = 1024;
const LAST_BUFFER: usize = 64 * 1024;

/// The home folder of the password entry of the effective uid of this process (`pw_dir`).
///
/// # Errors
///
/// [`PasswordEntryError`]: no entry, no home, an entry above 64 KiB, or the `errno` of the call.
pub fn home_of_effective_user() -> Result<PathBuf, PasswordEntryError> {
    // SAFETY: `geteuid` takes no argument, touches no memory and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let mut size = FIRST_BUFFER;
    loop {
        let mut buffer = vec![0 as c_char; size];
        let mut entry = libc::passwd::default();
        let mut found: *mut libc::passwd = ptr::null_mut();
        // SAFETY: `entry`, `buffer` (of `size` bytes) and `found` are valid places for what the
        // call writes; the strings of `entry` point into `buffer`, which lives until the copy
        // below.
        let code = unsafe {
            libc::getpwuid_r(
                uid,
                &raw mut entry,
                buffer.as_mut_ptr(),
                size,
                &raw mut found,
            )
        };
        match code {
            0 if found.is_null() => return Err(PasswordEntryError::NoEntry),
            0 => return home_of_entry(&entry),
            libc::ERANGE if size < LAST_BUFFER => size *= 4,
            libc::ERANGE => return Err(PasswordEntryError::TooLarge),
            other => return Err(PasswordEntryError::Os(other)),
        }
    }
}

/// The `pw_dir` of `entry`, copied out of the buffer its strings point into.
fn home_of_entry(entry: &libc::passwd) -> Result<PathBuf, PasswordEntryError> {
    if entry.pw_dir.is_null() {
        return Err(PasswordEntryError::NoHome);
    }
    // SAFETY: a successful `getpwuid_r` sets `pw_dir` to a NUL-terminated string inside the
    // caller's buffer, which is still alive.
    let home = unsafe { CStr::from_ptr(entry.pw_dir) };
    if home.is_empty() {
        return Err(PasswordEntryError::NoHome);
    }
    Ok(PathBuf::from(OsStr::from_bytes(home.to_bytes())))
}
