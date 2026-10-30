// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of kind "confirmed" cannot be sealed without the fresh
//! `DeviceList` token that R3 makes (ADR 0025 section 2.8.4; card PS-730).
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, write_grant::WriteGrant};
use pigeon_sdk::linking::AcceptedProvisioning;

fn probe(
    provisioning: &mut AcceptedProvisioning,
    device_key: &DeviceAuthPublicKey,
    grants: &[WriteGrant],
) {
    let _ = provisioning.seal_confirmed_reply(device_key, grants);
}

fn main() {}
