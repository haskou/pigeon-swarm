// SPDX-License-Identifier: AGPL-3.0-only
//! `from_state` of the `Pcg32` alias.

pub fn f(buffer: &mut [u8]) {
    let _ = rand_pcg::Pcg32::from_state(1, 2);
}
