// SPDX-License-Identifier: AGPL-3.0-only
//! `fill` of getrandom 0.4 (E12).

pub fn f(buffer: &mut [u8]) {
    let _ = getrandom04::fill(buffer);
}
