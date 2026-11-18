// SPDX-License-Identifier: AGPL-3.0-only
//! The challenge nonce entry (ADR 0013 row 12, PS-774), called once with no
//! `expect`, so it must be reported exactly once.

pub fn call() {
    let _ = pigeon_crypto::random::node_challenge_nonce();
}
