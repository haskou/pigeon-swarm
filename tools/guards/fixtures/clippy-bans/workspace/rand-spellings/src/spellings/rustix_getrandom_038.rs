// SPDX-License-Identifier: AGPL-3.0-only
//! `rustix::rand::getrandom` of 0.38 (E12): slice form.

pub fn f(buffer: &mut [u8]) {
    let _ = rustix038::rand::getrandom(buffer, rustix038::rand::GetRandomFlags::empty());
}
