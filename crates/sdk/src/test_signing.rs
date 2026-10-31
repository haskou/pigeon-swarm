// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK call `RecordSigner::device_list`,
//! which `crates/sdk/clippy.toml` bans (PS-401): a test signs the `DeviceList`
//! of a test account or a contact through [`device_list`], so the number of
//! reviewed `#[expect]` sites stays one for all of them. The product signs
//! through its own reviewed sites only (see `revocation`).

use pigeon_crypto::{
    error::RecordError,
    identity_records::{RecordSigner, device_list::DeviceSet},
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
