// SPDX-License-Identifier: AGPL-3.0-only
//! An `OwnIntroQueue` cannot be built with a struct expression:
//! its fields are private, so only `OwnIntroQueue::of` makes
//! one, from a `Profile`. A caller cannot name the queue of an
//! account or a device its profile does not hold.
use pigeon_crypto::{account::AccountId, device::DeviceId};
use pigeon_sdk::port::OwnIntroQueue;

fn probe(account_id: AccountId, device_id: DeviceId) -> OwnIntroQueue {
    OwnIntroQueue {
        account_id,
        device_id,
    }
}

fn main() {}
