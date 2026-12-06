// SPDX-License-Identifier: AGPL-3.0-only
//! `from_state` of the `Pcg64Dxsm` alias.

pub fn f(buffer: &mut [u8]) {
    let _ = rand_pcg::Pcg64Dxsm::from_state(1, 2);
}
