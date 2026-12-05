// SPDX-License-Identifier: AGPL-3.0-only
//! A normal dependent of the adapter crate that is not itself changed: the key type reaches it through the crypto API.

pub fn from_another_member() -> usize { pigeon_crypto::leak_public().0.len() } //~ KEY
