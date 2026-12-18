// SPDX-License-Identifier: AGPL-3.0-only
//! `read_boot_session_id` on macOS: `sysctlbyname("kern.bootsessionuuid")`.

use std::io;
use std::ptr;

use crate::boot_session::BUFFER_LENGTH;

/// The name of the boot session id in the kernel's table.
const NAME: &core::ffi::CStr = c"kern.bootsessionuuid";

/// The bytes the kernel writes for `kern.bootsessionuuid`, at most [`BUFFER_LENGTH`], as they
/// are (the trailing NUL included). The caller checks the form.
///
/// # Errors
///
/// The `errno` of `sysctlbyname` (`ENOMEM` when the answer is longer than the buffer).
pub fn read_boot_session_id() -> io::Result<Vec<u8>> {
    let mut buffer = [0_u8; BUFFER_LENGTH];
    let mut length: libc::size_t = BUFFER_LENGTH;
    // SAFETY: `NAME` is NUL-terminated, `buffer` holds `length` bytes for the answer, `length`
    // is a valid place for the length written back, and a null new value sets nothing.
    let code = unsafe {
        libc::sysctlbyname(
            NAME.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &raw mut length,
            ptr::null_mut(),
            0,
        )
    };
    if code != 0 {
        return Err(io::Error::last_os_error());
    }
    buffer
        .get(..length)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::Error::other("the kernel reported more bytes than the buffer holds"))
}
