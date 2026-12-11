// SPDX-License-Identifier: AGPL-3.0-only
//! A normal dependent of the crypto crate that is not itself changed: the suppression reaches it through a crypto macro.

pub fn from_another_member() -> usize {
    pigeon_crypto::suppressed!(1) //~ REFUSED
}
