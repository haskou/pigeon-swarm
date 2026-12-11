// SPDX-License-Identifier: AGPL-3.0-only
//! An `EvictionToken` has no `Clone`: one decision evicts one request once.
use pigeon_core::message_requests::EvictionToken;

fn probe(token: &EvictionToken) -> EvictionToken {
    token.clone()
}

fn main() {}
