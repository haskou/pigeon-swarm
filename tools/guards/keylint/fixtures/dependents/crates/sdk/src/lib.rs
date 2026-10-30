// SPDX-License-Identifier: AGPL-3.0-only
//! Another member: it names no libsignal crate, yet the key type reaches it through the crypto API.

pub fn from_another_member() -> usize { pigeon_crypto::leak_public().0.len() } //~ KEY
