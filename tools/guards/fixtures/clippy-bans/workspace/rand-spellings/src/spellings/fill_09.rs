// SPDX-License-Identifier: AGPL-3.0-only
//! `rand::fill` of 0.9 (E12).

pub fn f(buffer: &mut [u8; 4]) {
    rand09::fill(buffer);
}
