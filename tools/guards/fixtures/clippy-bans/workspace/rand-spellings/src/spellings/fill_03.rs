// SPDX-License-Identifier: AGPL-3.0-only
//! `fill` of getrandom 0.3 (E12).

pub fn f(buffer: &mut [u8]) {
    let _ = getrandom03::fill(buffer);
}
