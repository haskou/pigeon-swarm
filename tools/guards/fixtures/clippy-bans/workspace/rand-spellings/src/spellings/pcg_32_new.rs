// SPDX-License-Identifier: AGPL-3.0-only
//! The `Pcg32` alias constructor.

pub fn f(buffer: &mut [u8]) {
    let _ = rand_pcg::Pcg32::new(1, 2);
}
