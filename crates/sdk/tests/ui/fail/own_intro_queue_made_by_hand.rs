// SPDX-License-Identifier: AGPL-3.0-only
//! An `OwnIntroQueue` cannot be built with a struct expression: its fields are
//! private, so only `OwnIntroQueue::of` makes one, from a `Profile`. A caller
//! cannot name the queue of an account or a device its profile does not hold
//! (card PS-996).
use pigeon_crypto::{account::AccountId, device::DeviceId, device_auth::DeviceAuthKey};
use pigeon_sdk::port::OwnIntroQueue;

fn probe<'a>(
    account_id: AccountId,
    device_id: DeviceId,
    auth_key: &'a DeviceAuthKey,
) -> OwnIntroQueue<'a> {
    OwnIntroQueue {
        account_id,
        device_id,
        auth_key,
    }
}

fn main() {}
