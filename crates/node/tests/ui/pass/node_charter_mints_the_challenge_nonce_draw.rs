// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `node_charter_*` cases: the node mints a charter with the one constant
//! constructor and hands it to the challenge nonce draw, whose signature is exactly
//! `fn(&NodeCharter) -> [u8; CHALLENGE_NONCE_BYTES]` (ADR 0013 row 12). The draw is only named,
//! never run.
use pigeon_node_charter::NodeCharter;
use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;

const CHARTER: NodeCharter = NodeCharter::mint();

fn main() {
    let exact: fn(&NodeCharter) -> [u8; CHALLENGE_NONCE_BYTES] =
        pigeon_crypto::random::node_challenge_nonce;
    let _ = exact;
    fn draw() -> [u8; CHALLENGE_NONCE_BYTES] {
        pigeon_crypto::random::node_challenge_nonce(&CHARTER)
    }
    let _ = draw;
}
