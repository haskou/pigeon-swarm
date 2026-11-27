// SPDX-License-Identifier: AGPL-3.0-only
//! `from_state` through the alias `Pcg64` (E7).

pub fn f(buffer: &mut [u8]) {
    let _ = rand_pcg::Pcg64::from_state(1, 2);
}
