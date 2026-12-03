// SPDX-License-Identifier: AGPL-3.0-only
//! An `IntroSigner` cannot be built with a struct expression: its fields are
//! private, so only a `Profile` makes one (ADR 0028).
use pigeon_crypto::{account::AccountId, device::DeviceId};
use pigeon_sdk::port::IntroSigner;

fn another<'a>() -> IntroSigner<'a> {
    unimplemented!()
}

fn probe<'a>(account_id: AccountId, device_id: DeviceId) -> IntroSigner<'a> {
    IntroSigner {
        account_id,
        device_id,
        ..another()
    }
}

fn main() {}
