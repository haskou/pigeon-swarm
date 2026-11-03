// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter module: every shape of key use is allowed here and must stay silent.
#![allow(dead_code, unused)]
#![cfg_attr(
    not(pigeon_keys_audit),
    allow(
        clippy::disallowed_types,
        clippy::disallowed_methods,
        reason = "the fixture adapter names key types on purpose"
    )
)]

use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};
use libsignal_protocol::{IdentityKey, IdentityKeyPair, PreKeyBundle, kem};
use std::fmt::Debug;

mod test_support;

mod attr_derive;
mod audit;
mod cfg_forwarded;
mod cfgs;
mod chain;
mod climb;
mod dead;
mod foreign_glob;
mod glob_sibling;
mod local_macro;
mod macro_definitions;
mod foreign_macros;
mod macro_sites;
mod pass_through;
mod split_ident;

// A module declared in the adapter whose file lies outside it is outside (INSIDE rule: file under keys).
#[path = "../../included.rs"]
mod included; //~ KEY

// Tokens included from an outside file become code of the adapter module; the file is outside.
include!("../../included_tokens.rs"); //~ KEY

/// The newtype outside code is meant to hold.
pub struct CurvePublicKey(PublicKey);

/// A struct whose field is a key: its fields are not walked from outside, only its own use.
pub struct Holder {
    pub inner: PublicKey,
}

pub fn make_holder() -> Holder {
    Holder { inner: leak_public() }
}

/// A holder that reaches its key only through `Deref`, so outside code names no key type at all.
pub struct DerefHolder(PublicKey);

impl std::ops::Deref for DerefHolder {
    type Target = PublicKey;

    fn deref(&self) -> &PublicKey {
        &self.0
    }
}

pub fn deref_holder() -> DerefHolder {
    DerefHolder(leak_public())
}

/// A trait whose associated type is a key: outside code can name the key only as a projection.
pub trait Dress {
    type Out;
}

pub struct Dressed;

impl Dress for Dressed {
    type Out = PublicKey;
}

pub fn leak_public() -> PublicKey {
    PublicKey::deserialize(&[5_u8; 33]).unwrap()
}

pub fn accepts(key: &PublicKey) -> bool {
    !key.0.is_empty()
}

pub fn consume(key: PublicKey) -> usize {
    key.0.len()
}

pub fn consume_pair(pair: KeyPair) -> usize {
    pair.public_key.0.len()
}

/// Adapter helpers for the conversion cases (PS-447): a function that hands out a pair and one that takes
/// an identity pair, so outside code converts between them with no key type name in its own text.
pub fn fresh_pair() -> KeyPair {
    KeyPair::new(leak_public(), PrivateKey([0; 32]))
}

pub fn consume_identity_pair(pair: IdentityKeyPair) -> usize {
    pair.0.public_key.0.len()
}

pub fn identity_of(bundle: &PreKeyBundle) -> &IdentityKey {
    bundle.identity_key()
}

pub fn hidden_debug() -> impl Debug {
    leak_public()
}

pub fn check_generic<T: for<'a> TryFrom<&'a [u8]>>(bytes: &[u8]) -> bool {
    T::try_from(bytes).is_ok()
}

pub struct Checker;

/// Lets a caller reach a key type only through inference: the single impl below fixes the type argument.
pub trait Accepts<T> {}

impl Accepts<libsignal_core::curve::PublicKey> for Checker {}

impl Checker {
    pub fn count_accepted<T>(&self) -> usize
    where
        Self: Accepts<T>,
    {
        std::mem::size_of::<usize>()
    }
}

impl Checker {
    pub fn check<T: for<'a> TryFrom<&'a [u8]>>(&self, bytes: &[u8]) -> bool {
        T::try_from(bytes).is_ok()
    }
}

/// A macro written in the adapter is an error (criterion 16), and so is its use inside and outside it.
macro_rules! parse_public { //~ KEY
    ($bytes:expr) => {
        libsignal_core::curve::PublicKey::deserialize($bytes)
    };
}
pub(crate) use parse_public;

// Every shape, inside: nothing here may be reported.
pub fn inside_shapes(bytes: &[u8]) -> usize {
    let parsed: Option<PublicKey> = bytes.try_into().ok();
    let pair: Option<KeyPair> = None;
    let result: Result<PublicKey, ()> = Err(());
    let closure = { let key = leak_public(); move || key.0.len() };
    let alias: kem::PublicKey = bytes.try_into().unwrap();
    let literal = KeyPair { public_key: leak_public(), private_key: PrivateKey([0; 32]) };
    let Holder { inner } = make_holder();
    let from_macro = parse_public!(bytes); //~ KEY
    check_generic::<PublicKey>(bytes) as usize + closure() + inner.0.len() + literal.public_key.0.len() + consume(leak_public())
}

pub async fn inside_async() -> usize {
    let key = leak_public();
    std::future::ready(()).await;
    key.0.len()
}

pub const INSIDE_CONST: Option<KeyPair> = None;
pub static INSIDE_STATIC: Option<&PublicKey> = None;
pub type InsideAlias = PublicKey;
pub struct InsideHolds(pub IdentityKeyPair);

/// A macro defined outside the adapter and invoked here is an error: its body is not in the reviewed folder.
pub fn outside_macro_inside() -> usize {
    crate::cases::macros::outside_definition!() //~ KEY
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_may_be_used_in_adapter_tests() {
        let _ = leak_public();
    }
}
