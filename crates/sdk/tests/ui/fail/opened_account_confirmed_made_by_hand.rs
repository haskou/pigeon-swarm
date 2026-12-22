// SPDX-License-Identifier: AGPL-3.0-only
//! A `ConfirmedProfile` cannot be built with a struct expression: its field is private, so only
//! the read of the state makes one.
use pigeon_sdk::{ConfirmedProfile, Profile};

fn probe(profile: Profile) -> ConfirmedProfile {
    ConfirmedProfile { profile }
}

fn main() {}
