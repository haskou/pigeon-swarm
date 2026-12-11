// SPDX-License-Identifier: AGPL-3.0-only
//! An `EvictionToken` cannot be built with a struct expression from the SDK: its fields are
//! private to `pigeon_core::message_requests`, so only `admit` makes one and the SDK evicts only
//! the request the rule chose.
use pigeon_core::message_requests::EvictionToken;

fn probe() -> EvictionToken {
    EvictionToken {
        victim: [0; 32],
        head: Vec::new(),
        count: 0,
    }
}

fn main() {}
