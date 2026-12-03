// SPDX-License-Identifier: AGPL-3.0-only
//! The holder H2 of ADR 0028 section 2.5.5 for the device signer: it leaks no
//! key and is not copied, and its one field is the device state. The compiler
//! answers, not a reading of the source: a `derive` or an `impl` of one of the
//! traits in any module or crate of the build fails to build here, and so does
//! a field added to the signer or another type for the state.

use std::fmt;

use pigeon_store::device_state::DeviceState;

use super::DeviceSigner;
use crate::{
    profile::{Profile, capability::tests::assert_not_impl},
    test_seed::PASSWORD,
};

mod other_account;
mod permitted;

#[test]
fn the_signer_and_the_device_state_implement_no_print_copy_serialize_or_default() {
    assert_not_impl!(DeviceSigner, fmt::Debug);
    assert_not_impl!(DeviceSigner, fmt::Display);
    assert_not_impl!(DeviceSigner, serde::Serialize);
    assert_not_impl!(DeviceSigner, serde::Deserialize<'static>);
    assert_not_impl!(DeviceSigner, Clone);
    assert_not_impl!(DeviceSigner, Copy);
    assert_not_impl!(DeviceSigner, Default);
    assert_not_impl!(DeviceState, fmt::Debug);
    assert_not_impl!(DeviceState, fmt::Display);
    assert_not_impl!(DeviceState, serde::Serialize);
    assert_not_impl!(DeviceState, serde::Deserialize<'static>);
    assert_not_impl!(DeviceState, Clone);
    assert_not_impl!(DeviceState, Copy);
    assert_not_impl!(DeviceState, Default);
}

/// The one field of the signer is the device state, held by value:
/// destructuring without `..` fails to build when a field is added or the state
/// is held behind another type (an `Arc` that a second owner could clone).
#[test]
fn the_signer_holds_exactly_the_device_state() {
    const _: fn(DeviceSigner) -> DeviceState = |DeviceSigner { state }| state;
}

fn opened_profile(directory: &tempfile::TempDir) -> Profile {
    Profile::open_or_create(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        pigeon_crypto::mothers::provisioning_a(),
    )
    .unwrap()
}

#[test]
fn the_test_hook_lends_the_key_of_the_signer() {
    let directory = tempfile::tempdir().unwrap();
    let profile = opened_profile(&directory);

    assert_eq!(
        profile.device_key_for_test().public_key().unwrap(),
        profile.signer().public_key().unwrap()
    );
}
