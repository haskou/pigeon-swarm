// SPDX-License-Identifier: AGPL-3.0-only
//! The holder H2 of ADR 0028 section 2.5.5 for the vault: it leaks no key and is
//! not copied. The compiler answers, not a reading of the source: a `derive` or
//! an `impl` of one of the traits in any module or crate of the build fails to
//! build here, and a field of another type than the root key handle too. The
//! handle's own traits are asserted in `pigeon-key-protection`.

use std::fmt;

use super::Vault;
use crate::test_type_probes::assert_not_impl;

use pigeon_key_protection::handle::RootKeyHandle;

#[test]
fn the_vault_implements_no_print_copy_serialize_default_or_lend() {
    assert_not_impl!(Vault, fmt::Debug);
    assert_not_impl!(Vault, fmt::Display);
    assert_not_impl!(Vault, serde::Serialize);
    assert_not_impl!(Vault, serde::Deserialize<'static>);
    assert_not_impl!(Vault, Clone);
    assert_not_impl!(Vault, Copy);
    assert_not_impl!(Vault, Default);
    assert_not_impl!(Vault, std::borrow::Borrow<RootKeyHandle>);
    assert_not_impl!(Vault, AsRef<RootKeyHandle>);
    assert_not_impl!(Vault, std::ops::Deref);
}

/// The one field of the vault is the root key handle: destructuring without
/// `..` fails to build when a field is added or another field type is used.
#[test]
fn the_vault_holds_exactly_the_root_key_handle() {
    const _: fn(Vault) -> RootKeyHandle = |Vault { key }| key;
}
