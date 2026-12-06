// SPDX-License-Identifier: AGPL-3.0-only
//! `rustix::rand::getrandom_uninit` of 0.38 (E13).

pub fn f(buffer: &mut [u8]) {
    let _ = rustix038::rand::getrandom_uninit(&mut [], rustix038::rand::GetRandomFlags::empty());
}
