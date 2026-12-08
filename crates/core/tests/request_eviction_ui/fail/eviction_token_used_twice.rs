// SPDX-License-Identifier: AGPL-3.0-only
//! `into_parts` takes the `EvictionToken` by value: a token is read out once, and a second use
//! needs a new `admit` call.
use pigeon_core::message_requests::EvictionToken;

fn probe(token: EvictionToken) {
    let _ = token.into_parts();
    let _ = token.into_parts();
}

fn main() {}
