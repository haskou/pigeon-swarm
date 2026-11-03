// SPDX-License-Identifier: AGPL-3.0-only
//! Conversions into a key type that the compiler picks (PS-447): `From`, `Into`, `TryFrom` and
//! `TryInto`, called with the key type in the signature, inferred from a neighbour, spelled in a macro
//! argument, or passed as a function value. Every impl of libsignal b2a5c30 that has `PublicKey`,
//! `PrivateKey`, `KeyPair`, `IdentityKey` or `IdentityKeyPair` as its target has a case here, found
//! through the types the compiler assigned, never through the text. The `Key<Kind>` impl of the `kem`
//! module has its cases in `inferred.rs`.
//!
//! Each conversion line must be reported, and the markers are exact. C3, C4, C5, C6, C7, C9, C13 and
//! C15 start from bytes, so the target type of the conversion is what fires. C1, C2, C8, C11, C12, C14,
//! C16 and C17 start from a key by the head of their impl, so no key-free operand exists for them.
//! One marker per reported line.

use crate::keys;
use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};
use libsignal_protocol::{IdentityKey, IdentityKeyPair, SignalProtocolError};

// From<KeyPair> for IdentityKeyPair: the types are in the signature, the conversion has its own line.
pub fn c1_into_between_two_pairs(pair: KeyPair) -> IdentityKeyPair { //~ KEY
    pair.into() //~ KEY
}

// The same impl with no key name in the text: both ends come from adapter helpers.
pub fn c2_into_with_no_key_name() -> usize {
    keys::consume_identity_pair(keys::fresh_pair().into()) //~ KEY
}

// TryFrom<&[u8]> for IdentityKeyPair, through the trait path with the target inferred from the return.
pub fn c3_trait_function_with_an_inferred_target(bytes: &[u8]) -> Result<IdentityKeyPair, SignalProtocolError> { //~ KEY
    TryFrom::try_from(bytes) //~ KEY
}

// The same impl through `try_into` with the target in a let annotation.
pub fn c4_try_into_with_a_let_target(bytes: &[u8]) -> Result<usize, SignalProtocolError> {
    let pair: IdentityKeyPair = bytes.try_into()?; //~ KEY
    Ok(keys::consume_identity_pair(pair)) //~ KEY
}

// An empty turbofish between the tokens of a macro argument: the inherent `PublicKey::deserialize`,
// which the `TryFrom<&[u8]>` impl of `PublicKey` delegates to (C6 and C15 call the impl).
pub fn c5_empty_turbofish_in_a_macro(bytes: &[u8]) {
    assert!(PublicKey::<>::deserialize(bytes).is_ok()); //~ KEY
}

// The same impl through the trait with the target as its generic argument.
pub fn c6_trait_turbofish_in_a_macro(bytes: &[u8]) {
    assert!(TryInto::<PublicKey>::try_into(bytes).is_ok()); //~ KEY
}

// Paths assembled by `macro_rules!` from separate fragments: the lint judges the expanded types and
// reports at the call.
macro_rules! parse_with {
    ($type:ident, $bytes:expr) => {
        $type::deserialize($bytes)
    };
}

macro_rules! build_with {
    ($type:ident, $function:ident, $bytes:expr) => {
        $type::$function($bytes)
    };
}

pub fn c7_parse_assembled_by_a_macro(bytes: &[u8]) -> bool {
    parse_with!(PublicKey, bytes).is_ok() //~ KEY
}

pub fn c7_build_assembled_by_a_macro(bytes: &[u8]) -> bool {
    build_with!(IdentityKeyPair, try_from, bytes).is_ok() //~ KEY
}

// From<KeyPair> for IdentityKeyPair through the trait path, and as a function value.
pub fn c8_trait_function_from(pair: KeyPair) -> IdentityKeyPair { //~ KEY
    From::from(pair) //~ KEY
}

pub fn c8_conversion_as_a_value(pairs: Vec<KeyPair>) -> usize { //~ KEY
    pairs.into_iter().map(IdentityKeyPair::from).count() //~ KEY
}

// TryFrom<&[u8]> for IdentityKey. libsignal has no `Into` for it from bytes.
pub fn c9_identity_key_try_from(bytes: &[u8]) -> bool {
    IdentityKey::try_from(bytes).is_ok() //~ KEY
}

// TryFrom<PrivateKey> for IdentityKeyPair.
pub fn c11_pair_from_a_private_key(private_key: PrivateKey) -> bool { //~ KEY
    IdentityKeyPair::try_from(private_key).is_ok() //~ KEY
}

// From<IdentityKeyPair> for KeyPair.
pub fn c12_key_pair_from_an_identity_pair(pair: IdentityKeyPair) -> usize { //~ KEY
    let converted: KeyPair = pair.into(); //~ KEY
    keys::consume_pair(converted) //~ KEY
}

// TryFrom<&[u8]> for PrivateKey.
pub fn c13_private_key_try_from(bytes: &[u8]) -> bool {
    PrivateKey::try_from(bytes).is_ok() //~ KEY
}

// TryFrom<PrivateKey> for KeyPair.
pub fn c14_key_pair_try_from(private_key: PrivateKey) -> bool { //~ KEY
    KeyPair::try_from(private_key).is_ok() //~ KEY
}

// TryFrom<&[u8]> for PublicKey, spelled as the plain associated function.
pub fn c15_public_key_try_from(bytes: &[u8]) -> bool {
    PublicKey::try_from(bytes).is_ok() //~ KEY
}

// From<PublicKey> for IdentityKey (libsignal: derive_more::From).
pub fn c16_identity_key_from_a_public_key(public_key: PublicKey) -> usize { //~ KEY
    IdentityKey::from(public_key).0.0.len() //~ KEY
}

// From<IdentityKey> for PublicKey (libsignal: derive_more::Into).
pub fn c17_public_key_from_an_identity_key(identity_key: IdentityKey) -> bool { //~ KEY
    keys::accepts(&identity_key.into()) //~ KEY
}

// A member-local type named like a key, with its own TryFrom and Into: judged by its DefId, silent.
mod c10_lookalikes {
    pub struct KeyPair(pub [u8; 32]);

    pub struct PublicKey(pub [u8; 33]);

    impl TryFrom<&[u8]> for PublicKey {
        type Error = ();

        fn try_from(bytes: &[u8]) -> Result<Self, ()> {
            bytes.try_into().map(Self).map_err(|_| ())
        }
    }

    impl Into<PublicKey> for KeyPair {
        fn into(self) -> PublicKey {
            PublicKey([0; 33])
        }
    }

    pub fn convert(pair: KeyPair) -> usize {
        let public: PublicKey = pair.into();
        public.0.len()
    }

    pub fn parse(bytes: &[u8]) -> bool {
        PublicKey::try_from(bytes).is_ok() && TryInto::<PublicKey>::try_into(bytes).is_ok()
    }
}
