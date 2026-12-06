// SPDX-License-Identifier: AGPL-3.0-only
//! `rustix::rand::getrandom` of 1.x (E12): `Buffer` form.

pub fn f(buffer: &mut [u8]) {
    let _ = rustix::rand::getrandom(buffer, rustix::rand::GetRandomFlags::empty());
}
