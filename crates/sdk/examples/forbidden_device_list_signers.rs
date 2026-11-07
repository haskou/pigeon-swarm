// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the device-list signer bans in `clippy.toml` (card
//! PS-816, criterion 4; SL-PS401-r2 follow-up; PS-960 for `first_records`).
//!
//! Each function below signs an own `DeviceList` through one of the ways a
//! ban could be walked around: a method call, the fully qualified path, a
//! `use ... as` rename, a function value and a glob import. `first_records`,
//! which signs the first list of an account, gets the four shapes that apply
//! to a free function. `clippy_disallowed`
//! runs clippy on this example and counts one error per shape, so a ban that
//! names something unreachable, or a spelling clippy resolves differently, shows
//! up as a missing error. The example is never built into a product: it needs
//! the `lint-negative-controls` feature.

use pigeon_core::account::Account;
use pigeon_core::own_list::*;
use pigeon_core::own_list::{OwnListChange, VerifiedJoin, sign_own_list as renamed_signer};
use pigeon_core::registration::first_records as renamed_first_records;
use pigeon_core::registration::*;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::{
    RecordSigner,
    device_list::{DeviceSet, observation::intended::ListIntent},
};

/// `RecordSigner::device_list` through a method call.
fn method_call_device_list(signer: &RecordSigner<'_>, devices: &DeviceSet) {
    let _ = signer.device_list(2, devices);
}

/// `RecordSigner::device_list` through the fully qualified path.
fn ufcs_device_list(signer: &RecordSigner<'_>, devices: &DeviceSet) {
    let _ = RecordSigner::device_list(signer, 2, devices);
}

/// `RecordSigner::device_list_with_intent` through a method call.
fn method_call_device_list_with_intent(
    signer: &RecordSigner<'_>,
    devices: &DeviceSet,
    intent: &ListIntent<'_>,
) {
    let _ = signer.device_list_with_intent(2, devices, intent);
}

/// `RecordSigner::device_list_with_intent` through the fully qualified path.
fn ufcs_device_list_with_intent(
    signer: &RecordSigner<'_>,
    devices: &DeviceSet,
    intent: &ListIntent<'_>,
) {
    let _ = RecordSigner::device_list_with_intent(signer, 2, devices, intent);
}

/// `sign_own_list` under a name of the caller's choice.
fn renamed(account: &Account, join: &VerifiedJoin) {
    let _ = renamed_signer(account, join, &[], OwnListChange::Rejoin);
}

/// `sign_own_list` taken as a function value and called through it.
fn function_value(account: &Account, join: &VerifiedJoin) {
    let signer = pigeon_core::own_list::sign_own_list;
    let _ = signer(account, join, &[], OwnListChange::Rejoin);
}

/// `sign_own_list` reached through a glob import.
fn through_the_glob(account: &Account, join: &VerifiedJoin) {
    let _ = sign_own_list(account, join, &[], OwnListChange::Rejoin);
}

/// `first_records` through the fully qualified path.
fn qualified_first_records(account: &Account, device_key: &DeviceAuthKey, clock: &dyn Clock) {
    let _ = pigeon_core::registration::first_records(account, device_key, Vec::new(), clock);
}

/// `first_records` under a name of the caller's choice.
fn renamed_first_records_call(account: &Account, device_key: &DeviceAuthKey, clock: &dyn Clock) {
    let _ = renamed_first_records(account, device_key, Vec::new(), clock);
}

/// `first_records` taken as a function value and called through it.
fn first_records_function_value(account: &Account, device_key: &DeviceAuthKey, clock: &dyn Clock) {
    let signer = pigeon_core::registration::first_records;
    let _ = signer(account, device_key, Vec::new(), clock);
}

/// `first_records` reached through a glob import.
fn first_records_through_the_glob(
    account: &Account,
    device_key: &DeviceAuthKey,
    clock: &dyn Clock,
) {
    let _ = first_records(account, device_key, Vec::new(), clock);
}

fn main() {}
