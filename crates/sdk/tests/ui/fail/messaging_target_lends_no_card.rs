// SPDX-License-Identifier: AGPL-3.0-only
//! A messaging target lends no card and no node address outside the SDK, so a made target cannot
//! be turned into a card that names a mailbox node (ADR 0021 section 2.16): `card` is
//! crate-private (E0624).
use pigeon_sdk::MessagingTarget;

fn launders(target: &MessagingTarget) -> pigeon_sdk::ContactCard {
    target.card().clone()
}

fn main() {}
