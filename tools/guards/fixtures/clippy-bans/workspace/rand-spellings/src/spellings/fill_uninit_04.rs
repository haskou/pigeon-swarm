// SPDX-License-Identifier: AGPL-3.0-only
//! `fill_uninit` (E13).

pub fn f(buffer: &mut [std::mem::MaybeUninit<u8>]) {
    let _ = getrandom04::fill_uninit(buffer);
}
