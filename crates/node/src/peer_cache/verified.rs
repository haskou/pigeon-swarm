// SPDX-License-Identifier: AGPL-3.0-only
//! The one way into the cache: a success of an outbound dial (ADR 0010 O4).
//!
//! A [`VerifiedOutbound`] exists only for a connection this node opened,
//! pinned to the `PeerId` that authenticated, with a verified node proof and a
//! signed peer record of that same peer, at a dial address that passes the
//! dial filter. An inbound connection can never build one, nor can one that the
//! peer made this node open (ADR 0034 section 2.4), so no peer can put itself
//! into the cache by connecting.

use libp2p::{Multiaddr, PeerId, core::ConnectedPoint, core::PeerRecord};
use pigeon_net::dial_filter::DialPolicy;
use pigeon_proto::invitation::MAX_ENTRIES as MAX_ADDRESSES;

use super::address::{dialable, pinned_peer};
use crate::{connection_gate::OpenedBy, node_proof::ConnectionClass};

/// The facts of one verified outbound success. It has no `Clone`: one success
/// is counted once.
pub struct VerifiedOutbound {
    pub(super) peer: PeerId,
    /// The dial address first, then the record addresses that pass.
    pub(super) addresses: Vec<Multiaddr>,
}

impl VerifiedOutbound {
    /// The success of the connection at `point` that authenticated `peer` as
    /// `class`, with the signed peer record `record`, or `None` when any fact
    /// is missing: this node did not choose to dial it, its class is not
    /// [`ConnectionClass::Node`], the dial was not pinned to `peer`, the record
    /// is of another peer, or the dial address has not one of the four shapes
    /// or does not pass the dial filter under `policy`.
    ///
    /// The record adds its addresses of the four shapes that pass the filter,
    /// up to eight in all.
    #[must_use]
    pub fn new(
        point: &ConnectedPoint,
        peer: PeerId,
        class: ConnectionClass,
        record: &PeerRecord,
        policy: DialPolicy,
    ) -> Option<Self> {
        let OpenedBy::ThisNode { address } = OpenedBy::of(point) else {
            return None;
        };
        if class != ConnectionClass::Node || record.peer_id() != peer {
            return None;
        }
        if pinned_peer(address) != Some(peer) {
            return None;
        }
        let mut addresses = vec![dialable(address, peer, policy)?];
        for listed in record.addresses() {
            if addresses.len() >= MAX_ADDRESSES {
                break;
            }
            if let Some(address) = dialable(listed, peer, policy)
                && !addresses.contains(&address)
            {
                addresses.push(address);
            }
        }
        Some(Self { peer, addresses })
    }
}

#[cfg(test)]
mod tests;
