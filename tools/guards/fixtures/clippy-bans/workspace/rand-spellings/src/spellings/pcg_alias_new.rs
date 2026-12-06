// SPDX-License-Identifier: AGPL-3.0-only
//! A constructor through the alias `Pcg64` of the defining type (E7).

pub fn f(buffer: &mut [u8]) {
    let _ = rand_pcg::Pcg64::new(1, 2);
}
