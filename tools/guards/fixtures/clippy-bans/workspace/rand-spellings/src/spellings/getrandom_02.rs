// SPDX-License-Identifier: AGPL-3.0-only
//! `getrandom` of 0.2 (E12).

pub fn f(buffer: &mut [u8]) {
    let _ = getrandom02::getrandom(buffer);
}
