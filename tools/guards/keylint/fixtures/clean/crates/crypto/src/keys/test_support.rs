// SPDX-License-Identifier: AGPL-3.0-only
//! Test helper inside the adapter: it is inside because it is in `keys`, with no other exemption.
#![cfg(test)]

use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};

pub fn test_pair() -> KeyPair {
    KeyPair::new(PublicKey([5; 33]), PrivateKey([1; 32]))
}
