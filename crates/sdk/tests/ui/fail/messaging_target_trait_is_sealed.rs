// SPDX-License-Identifier: AGPL-3.0-only
//! Only a contact card and a messaging target stand for a target of the send family: the trait is
//! sealed, so no outside type can implement it (E0277).
use pigeon_sdk::{AsMessagingTarget, MessagingTarget};

struct Forged;

impl AsMessagingTarget for Forged {
    fn messaging_target(&self) -> MessagingTarget {
        unreachable!()
    }
}

fn main() {}
