// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for `profile_device_is_crate_private`: the public half of the
//! device key stays readable from outside the SDK, so the failure cannot be the
//! harness.
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_sdk::{Profile, error::SdkError};

fn read(profile: &Profile) -> Result<DeviceAuthPublicKey, SdkError> {
    profile.device_public_key()
}

fn main() {}
