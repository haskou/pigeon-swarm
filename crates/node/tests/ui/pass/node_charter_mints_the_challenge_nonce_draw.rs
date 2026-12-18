// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `node_charter_*` cases: the node mints a charter with the one constant
//! constructor and hands it to the challenge nonce draw, whose signature is exactly
//! `fn(&NodeCharter, &NodeHedgeKey, &dyn Clock) -> Result<[u8; CHALLENGE_NONCE_BYTES], CryptoError>`
//! (ADR 0013 row 12). The draw is only named, never run.
use pigeon_crypto::{clock::Clock, error::CryptoError, node_keys::NodeHedgeKey};
use pigeon_node_charter::NodeCharter;
use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;

const CHARTER: NodeCharter = NodeCharter::mint();

fn main() {
    let exact: fn(
        &NodeCharter,
        &NodeHedgeKey,
        &dyn Clock,
    ) -> Result<[u8; CHALLENGE_NONCE_BYTES], CryptoError> =
        pigeon_crypto::random::node_challenge_nonce;
    let _ = exact;
    fn draw(
        hedge_key: &NodeHedgeKey,
        clock: &dyn Clock,
    ) -> Result<[u8; CHALLENGE_NONCE_BYTES], CryptoError> {
        pigeon_crypto::random::node_challenge_nonce(&CHARTER, hedge_key, clock)
    }
    let _ = draw;
}
