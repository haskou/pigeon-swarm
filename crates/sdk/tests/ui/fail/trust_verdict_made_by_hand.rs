// SPDX-License-Identifier: AGPL-3.0-only
//! A `TrustVerdict` cannot be built with a struct expression from the SDK: its fields are private
//! to `pigeon_core::contacts::trust`, so only `decide` makes one and the store applies only a
//! decided verdict.
use pigeon_core::contacts::trust::{Transition, TrustVerdict};
use pigeon_crypto::account::AccountId;

fn probe(subject: AccountId) -> TrustVerdict {
    TrustVerdict {
        subject,
        read: None,
        transition: Transition::Verify,
        next: None,
    }
}

fn main() {}
