// SPDX-License-Identifier: AGPL-3.0-only
//! Struct literals and constructors (E4: T08, T09, T10): the literal and its field expressions carry
//! the key types.

use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};

pub fn t08_struct_literal(bytes: &[u8]) -> bool {
    let _pair = KeyPair { //~ KEY
        public_key: bytes.try_into().unwrap(), //~ KEY
        private_key: PrivateKey([0; 32]), //~ KEY
    };
    true
}

pub fn t09_constructor(bytes: &[u8]) -> bool { KeyPair::new(bytes.try_into().unwrap(), PrivateKey([0; 32])).public_key.0.is_empty() } //~ KEY

pub fn t10_tuple_struct() -> usize { PublicKey([0; 33]).0.len() } //~ KEY
