// SPDX-License-Identifier: AGPL-3.0-only
//! The `Pcg64Dxsm` alias constructor.

pub fn f(buffer: &mut [u8]) {
    let _ = rand_pcg::Pcg64Dxsm::new(1, 2);
}
