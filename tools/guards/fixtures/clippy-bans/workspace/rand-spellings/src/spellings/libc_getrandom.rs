// SPDX-License-Identifier: AGPL-3.0-only
//! `libc::getrandom`, the system call wrapper (E13).

pub fn f(buffer: &mut [u8]) {
    let _ = unsafe { libc::getrandom(buffer.as_mut_ptr().cast(), buffer.len(), 0) };
}
