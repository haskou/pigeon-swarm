// SPDX-License-Identifier: AGPL-3.0-only
//! The challenge nonce draw of the node (ADR 0013 row 12) takes a `&NodeCharter`, a
//! `&NodeHedgeKey` and a clock; a call without them does not compile (E0061).

fn main() {
    let _ = pigeon_crypto::random::node_challenge_nonce();
}
