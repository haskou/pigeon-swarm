// SPDX-License-Identifier: AGPL-3.0-only
//! The links over which a forwarder reaches a target (ADR 0040 section 2.1). A link
//! is one connection, never a `PeerId`: the caller adds the connection on which a
//! peer holds a live reservation (public network), or the one that a peer dialed
//! (private network), and removes it when that ends.

use std::collections::HashSet;

use libp2p::{PeerId, swarm::ConnectionId};
use pigeon_net::forwarding::PathNetwork;

/// The links of a private network. The cap on reservations bounds those of the public
/// one.
const LINKS_OF_A_PRIVATE_NETWORK: usize = 8;

/// The links of one instance.
#[derive(Debug)]
pub struct Links {
    network: PathNetwork,
    listed: HashSet<PeerId>,
    /// In the order they came. On a private network some of them are no link.
    added: Vec<(ConnectionId, PeerId)>,
}

impl Links {
    /// No link yet. A private network counts 8 of the added connections: those of
    /// the peers in `listed` first, then the others in the order they came.
    #[must_use]
    pub const fn new(network: PathNetwork, listed: HashSet<PeerId>) -> Self {
        Self {
            network,
            listed,
            added: Vec::new(),
        }
    }

    /// `connection` to `peer` can be a link from now on.
    pub fn add(&mut self, connection: ConnectionId, peer: PeerId) {
        self.added.push((connection, peer));
    }

    /// `connection` ended, or its reservation did.
    pub fn remove(&mut self, connection: ConnectionId) {
        self.added.retain(|(added, _)| *added != connection);
    }

    /// The oldest link to `peer`.
    #[must_use]
    pub fn to(&self, peer: &PeerId) -> Option<ConnectionId> {
        let mut links = self.links();
        links
            .find(|(_, target)| target == peer)
            .map(|(connection, _)| connection)
    }

    /// Whether `connection` is a link, and so stays out of the idle timeout.
    #[must_use]
    pub fn holds(&self, connection: ConnectionId) -> bool {
        self.links().any(|(link, _)| link == connection)
    }

    /// The links with their peers.
    pub(super) fn links(&self) -> impl Iterator<Item = (ConnectionId, PeerId)> {
        let most = match self.network {
            PathNetwork::Public => usize::MAX,
            PathNetwork::Private => LINKS_OF_A_PRIVATE_NETWORK,
        };
        let of = |listed: bool| {
            let added = self.added.iter().copied();
            added.filter(move |(_, peer)| self.listed.contains(peer) == listed)
        };
        of(true).chain(of(false)).take(most)
    }
}
