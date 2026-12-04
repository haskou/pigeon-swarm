// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for `profile_signer_is_crate_private` of `pigeon-libp2p-client`: the public half
//! of the device key stays readable from outside the SDK, so that failure cannot be the harness.
use pigeon_sdk::{DeviceAuthPublicKey, Profile, error::SdkError};

fn read(profile: &Profile) -> Result<DeviceAuthPublicKey, SdkError> {
    profile.device_public_key()
}

fn main() {}
