// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation of a real token node, for the tests whose client registers a mailbox by an
//! admission token.
//!
//! An invitation entry may not name a loopback address, so an entry here carries a documentation
//! address (`192.0.2.0/24`) with the real peer id of the node; the client reaches the node at the
//! address of its roles and binds the token to the peer id its handshake proved, never to the entry
//! address.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, dead_code)]

use pigeon_crypto::admission_token::AdmissionToken;
use pigeon_proto::invitation::{Invitation, InvitationEntry};

use super::now_ms;

/// `/p2p` (421 as a varint) and the multihash length 38.
const P2P_PREFIX: [u8; 3] = [0xa5, 0x03, 0x26];
/// One hour, well inside the token lifetime the node gives.
const HOUR_MS: u64 = 3_600_000;

/// The peer id of the node at `address`, as a handshake proves it.
pub async fn peer_id_at(address: &str) -> Vec<u8> {
    super::connect_own(address).await.unwrap().node_peer_id()
}

/// `/ip4/192.0.2.<last>/tcp/4001/p2p/<peer>`: a documentation address with a
/// real peer id.
pub fn entry(last: u8, peer: &[u8]) -> InvitationEntry {
    let mut bytes = vec![0x04, 192, 0, 2, last, 0x06];
    bytes.extend(4001_u16.to_be_bytes());
    bytes.extend(P2P_PREFIX);
    bytes.extend(peer);
    InvitationEntry::from_bytes(&bytes).unwrap()
}

/// The text of an invitation of `entries` (ascending) whose token `printed`
/// was issued by the entry at `issuer`.
pub fn invitation(printed: &str, issuer: usize, entries: Vec<InvitationEntry>) -> Vec<u8> {
    let token = AdmissionToken::from_printed(printed).unwrap().to_wire();
    Invitation::new(now_ms() + HOUR_MS, Some((token, issuer)), entries)
        .unwrap()
        .to_text()
        .as_bytes()
        .to_vec()
}
