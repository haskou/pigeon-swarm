// SPDX-License-Identifier: AGPL-3.0-only
//! `getrandom_uninit` of 0.2 (E13).

pub fn f(buffer: &mut [std::mem::MaybeUninit<u8>]) {
    let _ = getrandom02::getrandom_uninit(buffer);
}
