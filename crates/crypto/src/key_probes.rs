// SPDX-License-Identifier: AGPL-3.0-only
//! Probes that a key newtype implements no trait that would let a value be
//! built, read or printed around its canonical parser. The newtypes are
//! `pub(crate)`, so the probe runs inside the crate instead of in a
//! compile-fail case outside the crate.
//!
//! This module lives beside `keys`, not inside it: the key adapter defines no
//! macro (`tools/guards/keylint`), and the probe is a
//! `macro_rules!` that only the tests use.
//!
//! `implements!(Type: Bound)` is `true` exactly when `Type: Bound` holds. It
//! uses the inherent-beats-trait rule: a local trait supplies `false` for
//! every type, and an inherent method with the bound supplies `true` where
//! the bound holds. The positive controls below show the probe is not stuck
//! on `false`.

use pigeon_keys::curve::CurvePrivateKey;

use pigeon_keys::curve::CurvePublicKey;

use pigeon_keys::kem::KemPublicKey;

use pigeon_keys::kem::KemSecretKey;
use std::ops::Deref;

/// Whether `$type` implements the bound `$($bound)+`, decided at compile time.
macro_rules! implements {
    ($type:ty: $($bound:tt)+) => {{
        struct Probe<T>(std::marker::PhantomData<T>);
        #[allow(dead_code, reason = "unused when the bound holds")]
        trait Fallback {
            fn holds(&self) -> bool {
                false
            }
        }
        impl<T> Fallback for Probe<T> {}
        impl<T: $($bound)+> Probe<T> {
            #[allow(dead_code, reason = "unused when the bound does not hold")]
            fn holds(&self) -> bool {
                true
            }
        }
        Probe::<$type>(std::marker::PhantomData).holds()
    }};
}

pub(crate) use implements;

#[test]
fn the_probe_sees_a_trait_that_is_implemented() {
    assert!(implements!([u8; 4]: Default));
    assert!(implements!([u8; 4]: AsRef<[u8]>));
    assert!(implements!(Vec<u8>: Deref));
    assert!(implements!([u8; 33]: From<[u8; 33]>));
    assert!(implements!(CurvePublicKey: Copy));
    assert!(implements!(CurvePublicKey: std::fmt::Debug));
    assert!(implements!(KemPublicKey: Clone));
}

#[test]
fn the_probe_sees_a_trait_that_is_missing() {
    assert!(!implements!(String: Copy));
    assert!(!implements!(CurvePrivateKey: From<[u8; 4]>));
}

#[test]
fn no_key_newtype_can_be_built_from_raw_bytes_by_a_trait() {
    assert!(!implements!(CurvePublicKey: From<[u8; 33]>));
    assert!(!implements!(CurvePublicKey: From<Vec<u8>>));
    assert!(!implements!(CurvePublicKey: for<'a> From<&'a [u8]>));
    assert!(!implements!(CurvePublicKey: for<'a> TryFrom<&'a [u8]>));
    assert!(!implements!(CurvePublicKey: TryFrom<Vec<u8>>));
    assert!(!implements!(CurvePublicKey: std::str::FromStr));
    assert!(!implements!(CurvePrivateKey: From<[u8; 32]>));
    assert!(!implements!(CurvePrivateKey: for<'a> TryFrom<&'a [u8]>));
    assert!(!implements!(KemPublicKey: From<Vec<u8>>));
    assert!(!implements!(KemPublicKey: for<'a> TryFrom<&'a [u8]>));
    assert!(!implements!(KemSecretKey: From<Vec<u8>>));
    assert!(!implements!(KemSecretKey: for<'a> TryFrom<&'a [u8]>));
}

#[test]
fn no_key_newtype_has_a_default_value() {
    assert!(!implements!(CurvePublicKey: Default));
    assert!(!implements!(CurvePrivateKey: Default));
    assert!(!implements!(KemPublicKey: Default));
    assert!(!implements!(KemSecretKey: Default));
}

#[test]
fn no_key_newtype_derefs_or_borrows_as_bytes() {
    assert!(!implements!(CurvePublicKey: Deref));
    assert!(!implements!(CurvePublicKey: AsRef<[u8]>));
    assert!(!implements!(CurvePublicKey: std::borrow::Borrow<[u8]>));
    assert!(!implements!(CurvePrivateKey: Deref));
    assert!(!implements!(CurvePrivateKey: AsRef<[u8]>));
    assert!(!implements!(KemPublicKey: Deref));
    assert!(!implements!(KemPublicKey: AsRef<[u8]>));
    assert!(!implements!(KemSecretKey: Deref));
    assert!(!implements!(KemSecretKey: AsRef<[u8]>));
}

#[test]
fn the_secret_newtypes_cannot_be_printed_copied_cloned_or_serialized() {
    assert!(!implements!(CurvePrivateKey: std::fmt::Debug));
    assert!(!implements!(CurvePrivateKey: std::fmt::Display));
    assert!(!implements!(CurvePrivateKey: Clone));
    assert!(!implements!(CurvePrivateKey: serde::Serialize));
    assert!(!implements!(KemSecretKey: std::fmt::Debug));
    assert!(!implements!(KemSecretKey: std::fmt::Display));
    assert!(!implements!(KemSecretKey: Clone));
    assert!(!implements!(KemSecretKey: serde::Serialize));
}

#[test]
fn the_public_newtypes_are_not_serializable_or_deserializable() {
    assert!(!implements!(CurvePublicKey: serde::Serialize));
    assert!(!implements!(CurvePublicKey: serde::de::DeserializeOwned));
    assert!(!implements!(KemPublicKey: serde::Serialize));
    assert!(!implements!(KemPublicKey: serde::de::DeserializeOwned));
}
