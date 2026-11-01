// SPDX-License-Identifier: AGPL-3.0-only
//! A local module at the crate root named like the dependency `pigeon-macros`: the printed path of
//! `pigeon_macros::device_list` is the same for this module and for the extern crate once the
//! `use crate::pigeon_macros;` of `test_signing.rs` is deleted (SL-PS833 F2).

use crate::signer::Signer;

/// The local twin of `pigeon_macros::device_list`.
pub(crate) fn device_list(signer: &Signer) -> u32 {
    signer.device_list()
}
