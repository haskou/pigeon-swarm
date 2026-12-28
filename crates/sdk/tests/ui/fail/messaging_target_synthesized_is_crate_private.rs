// SPDX-License-Identifier: AGPL-3.0-only
//! A synthesized messaging target is made only by `Messenger::target_of_contact` (ADR 0021
//! section 2.16): its constructor is crate-private (E0624).
use pigeon_crypto::account::AccountId;
use pigeon_sdk::MessagingTarget;

fn makes(account: &AccountId) -> MessagingTarget {
    MessagingTarget::synthesized(account, "/dns4/node/tcp/1").unwrap()
}

fn main() {}
