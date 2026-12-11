// SPDX-License-Identifier: AGPL-3.0-only
//! An `EvictionToken` has no `Default`: no empty token stands for an eviction that was not decided.
use pigeon_core::message_requests::EvictionToken;

fn probe() -> EvictionToken {
    EvictionToken::default()
}

fn main() {}
