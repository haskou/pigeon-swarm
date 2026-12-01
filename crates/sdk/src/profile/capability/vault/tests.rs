// SPDX-License-Identifier: AGPL-3.0-only
//! The holder H2 of ADR 0028 section 2.5.5 for the vault: it leaks no key and is
//! not copied. The compiler answers, not a reading of the source: a `derive` or
//! an `impl` of one of the traits in any module or crate of the build fails to
//! build here, and a field of another type than the zeroizing `RootKey` too.

use std::fmt;

use super::Vault;
use crate::profile::capability::tests::assert_not_impl;

use pigeon_crypto::local_protection::RootKey;

#[test]
fn the_vault_and_the_root_key_implement_no_print_copy_serialize_default_or_lend() {
    assert_not_impl!(Vault, fmt::Debug);
    assert_not_impl!(Vault, fmt::Display);
    assert_not_impl!(Vault, serde::Serialize);
    assert_not_impl!(Vault, serde::Deserialize<'static>);
    assert_not_impl!(Vault, Clone);
    assert_not_impl!(Vault, Copy);
    assert_not_impl!(Vault, Default);
    assert_not_impl!(Vault, std::borrow::Borrow<RootKey>);
    assert_not_impl!(Vault, AsRef<RootKey>);
    assert_not_impl!(Vault, std::ops::Deref);
    assert_not_impl!(RootKey, fmt::Debug);
    assert_not_impl!(RootKey, fmt::Display);
    assert_not_impl!(RootKey, serde::Serialize);
    assert_not_impl!(RootKey, serde::Deserialize<'static>);
    assert_not_impl!(RootKey, Clone);
    assert_not_impl!(RootKey, Copy);
    assert_not_impl!(RootKey, Default);
}

/// The one field of the vault is the zeroizing `RootKey`: destructuring without
/// `..` fails to build when a field is added or another field type is used (a
/// copy of the bytes in a `[u8; 32]` or a wrapper that does not zeroize).
#[test]
fn the_vault_holds_exactly_the_root_key() {
    const _: fn(Vault) -> RootKey = |Vault { root_key }| root_key;
}
