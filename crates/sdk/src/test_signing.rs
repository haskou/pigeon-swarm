// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK call `RecordSigner::device_list`
//! and `RecordSigner::device_list_with_intent`, which `crates/sdk/clippy.toml`
//! bans (PS-401, PS-829): a test signs the `DeviceList` of a test account or a
//! contact through [`device_list`], and the list of a gated keep with its
//! intended change through [`device_list_with_intent`], so the number of
//! reviewed `#[expect]` sites stays one per signer. The product signs through
//! its own reviewed sites only (see `revocation`). Each `#[expect]` here is
//! also the negative control of its `clippy.toml` entry: an entry that stops
//! firing leaves the expectation unfulfilled, which fails `clippy -D warnings`.

use pigeon_crypto::{
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{
            DeviceSet,
            observation::intended::{IntendedDeviceList, ListIntent},
        },
    },
};

/// Signs `DeviceList` `version` with `devices` using `signer`, as a test plays
/// a device that holds the keys of its account.
///
/// # Errors
/// As `RecordSigner::device_list`.
pub(crate) fn device_list(
    signer: &RecordSigner<'_>,
    version: u64,
    devices: &DeviceSet,
) -> Result<Vec<u8>, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-401): the signer of the SDK unit tests, over test accounts"
    )]
    let list = signer.device_list(version, devices);
    list
}

/// Signs `DeviceList` `version` with `devices` using `signer`, with `intent` as
/// the change of the gated operation a test plays (A9, or the failure rule of
/// a reconcile).
///
/// # Errors
/// As `RecordSigner::device_list_with_intent`.
pub(crate) fn device_list_with_intent(
    signer: &RecordSigner<'_>,
    version: u64,
    devices: &DeviceSet,
    intent: &ListIntent<'_>,
) -> Result<IntendedDeviceList, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-829): the signer of the SDK unit tests for a gated keep, over test accounts"
    )]
    let list = signer.device_list_with_intent(version, devices, intent);
    list
}
