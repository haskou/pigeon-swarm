// SPDX-License-Identifier: AGPL-3.0-only
//! Wrapped keys: `Option`, `Result`, references, boxes, vectors, tuples, arrays.

use libsignal_core::curve::{KeyPair, PublicKey};

pub fn option_of_pair() -> Option<KeyPair> { None } //~ KEY

pub fn result_of_public() -> Result<PublicKey, ()> { Err(()) } //~ KEY

pub fn reference_to_identity<'a>(key: &'a libsignal_protocol::IdentityKey) -> &'a libsignal_protocol::IdentityKey { key } //~ KEY

pub fn boxed_pair() -> Box<libsignal_protocol::IdentityKeyPair> { loop {} } //~ KEY

pub fn vector_of_keys() -> Vec<PublicKey> { Vec::new() } //~ KEY

pub fn tuple_with_key() -> (u8, PublicKey) { loop {} } //~ KEY

pub fn array_of_keys() -> [PublicKey; 0] { [] } //~ KEY

pub fn dyn_argument() -> Box<dyn Fn(&PublicKey)> { Box::new(|_| ()) } //~ KEY

pub fn function_pointer() -> fn(&PublicKey) -> bool { |_| true } //~ KEY
