// SPDX-License-Identifier: AGPL-3.0-only
//! An `IntroSigner` cannot be built with a struct expression: its fields are
//! private, so only the queue makes one (ADR 0028).
use pigeon_crypto::{account::AccountId, device::DeviceId, device_auth::DeviceAuthKey};
use pigeon_sdk::port::IntroSigner;

fn probe<'a>(
    account_id: AccountId,
    device_id: DeviceId,
    device_key: &'a DeviceAuthKey,
) -> IntroSigner<'a> {
    IntroSigner {
        account_id,
        device_id,
        device_key,
    }
}

fn main() {}
