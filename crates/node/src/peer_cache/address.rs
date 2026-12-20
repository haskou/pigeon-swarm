// SPDX-License-Identifier: AGPL-3.0-only
//! The addresses a cache entry may hold: the four shapes of an invitation
//! entry (networks design section 4.3.1 item 2),
//! `/ip4|ip6/<a>/tcp/<port>` and `/ip4|ip6/<a>/udp/<port>/quic-v1`, each
//! pinned by `/p2p/<id>` in the dial form.
//!
//! The one reader of those shapes is `pigeon_proto::invitation::InvitationEntry`:
//! it accepts only the canonical bytes of the four shapes, with a port and a
//! host outside the refused class, so one address has one encoding. The cache
//! adds the pin to the peer and the dial filter.

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_net::dial_filter::{DialPolicy, check_dial};
use pigeon_proto::invitation::InvitationEntry;

/// The peer that `address` ends in `/p2p/<id>` for, when it does.
pub(crate) fn pinned_peer(address: &Multiaddr) -> Option<PeerId> {
    match address.iter().last()? {
        Protocol::P2p(peer) => Some(peer),
        _ => None,
    }
}

/// `address` in the dial form for `peer`, when it has one of the four shapes,
/// is not pinned to another peer and passes the dial filter under `policy`.
pub(super) fn dialable(address: &Multiaddr, peer: PeerId, policy: DialPolicy) -> Option<Multiaddr> {
    let pinned = match pinned_peer(address) {
        Some(pinned) if pinned == peer => address.clone(),
        Some(_) => return None,
        None => address.clone().with(Protocol::P2p(peer)),
    };
    InvitationEntry::from_bytes(&pinned.to_vec()).ok()?;
    check_dial(&pinned, policy).ok()?;
    Some(pinned)
}

/// The address in `bytes`, when it is a canonical entry of the four shapes
/// pinned to `peer`. The caller has taken at most 255 bytes of a file whose
/// size is already bounded.
pub(super) fn from_file_bytes(bytes: &[u8], peer: PeerId) -> Option<Multiaddr> {
    InvitationEntry::from_bytes(bytes).ok()?;
    let address = Multiaddr::try_from(bytes.to_vec()).ok()?;
    (pinned_peer(&address) == Some(peer)).then_some(address)
}
