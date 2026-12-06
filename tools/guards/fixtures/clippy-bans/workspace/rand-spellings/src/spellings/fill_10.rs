// SPDX-License-Identifier: AGPL-3.0-only
//! `rand::fill` of 0.10 (E12).

pub fn f(buffer: &mut [u8; 4]) {
    rand10::fill(&mut buffer[..]);
}
