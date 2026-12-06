// SPDX-License-Identifier: AGPL-3.0-only
//! `libc::getentropy` (E13).

pub fn f(buffer: &mut [u8]) {
    let _ = unsafe { libc::getentropy(buffer.as_mut_ptr().cast(), buffer.len()) };
}
