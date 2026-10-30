// SPDX-License-Identifier: AGPL-3.0-only
//! Targets of `try_into` and `try_from` that no line of this file spells (E3: M21b, M21c, M21d, T26,
//! T04c): the key type appears only in the types the compiler infers.

use crate::keys;

fn parse_any<T: for<'a> TryFrom<&'a [u8]>>(bytes: &[u8]) -> Option<T> {
    T::try_from(bytes).ok()
}

pub fn m21b_argument(bytes: &[u8]) -> bool { keys::accepts(&bytes.try_into().unwrap()) } //~ KEY

pub fn m21c_local(bytes: &[u8]) -> bool {
    let parsed = TryFrom::try_from(bytes).unwrap(); //~ KEY
    keys::accepts(&parsed) //~ KEY
}

pub fn m21d_by_value(bytes: &[u8]) -> usize { keys::consume(bytes.try_into().unwrap()) } //~ KEY

pub fn t26_generic_helper(bytes: &[u8]) -> bool { keys::accepts(&parse_any(bytes).unwrap()) } //~ KEY

pub fn t04c_kem_alias(bytes: &[u8]) -> usize {
    let key: libsignal_protocol::kem::PublicKey = bytes.try_into().unwrap(); //~ KEY
    key.bytes.len() //~ KEY
}

pub fn kem_inferred(bytes: &[u8]) -> usize {
    let key = libsignal_protocol::kem::Key::<libsignal_protocol::kem::Secret>::try_from(bytes).unwrap(); //~ KEY
    key.bytes.len() //~ KEY
}
