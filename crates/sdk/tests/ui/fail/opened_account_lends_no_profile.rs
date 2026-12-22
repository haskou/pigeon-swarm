// SPDX-License-Identifier: AGPL-3.0-only
//! A `ConfirmedProfile` does not hand its `Profile` out: the one reader of it is crate-private.
use pigeon_sdk::ConfirmedProfile;

fn probe(confirmed: ConfirmedProfile) {
    let _profile = confirmed.into_profile();
}

fn main() {}
