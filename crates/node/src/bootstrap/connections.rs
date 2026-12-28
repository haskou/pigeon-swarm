// SPDX-License-Identifier: AGPL-3.0-only
//! The facts about each open connection that make its peer authenticated: the
//! handshake named the `PeerId`, a node proof verified on the connection, and
//! an Identify signed peer record of that same peer verified. The three
//! arrive in any order, so each connection keeps what it has until the last
//! one comes.
//!
//! A connection the node dialled to a pinned `PeerId` that is not the peer
//! that answered is never counted, whatever else holds. The memory held is one
//! entry per open connection, which the connection gate bounds.

use std::collections::{HashMap, HashSet};

use libp2p::{
    PeerId,
    core::{ConnectedPoint, PeerRecord},
    swarm::ConnectionId,
};

use crate::{connection_gate::OpenedBy, peer_cache::pinned_peer};

/// A connection that has all its facts, handed over once.
pub(super) struct Authenticated {
    pub(super) connection: ConnectionId,
    pub(super) peer: PeerId,
    pub(super) point: ConnectedPoint,
    pub(super) record: PeerRecord,
}

struct Facts {
    peer: PeerId,
    point: ConnectedPoint,
    node_verified: bool,
    record: Option<PeerRecord>,
    counted: bool,
}

impl Facts {
    /// Whether this node dialled an address that pins a peer other than the
    /// one that answered.
    fn answered_by_another_peer(&self) -> bool {
        match &self.point {
            ConnectedPoint::Dialer { address, .. } => {
                pinned_peer(address).is_some_and(|pinned| pinned != self.peer)
            }
            ConnectedPoint::Listener { .. } => false,
        }
    }

    /// Whether this node chose to dial the connection and it is counted.
    fn dialed_and_counted(&self) -> bool {
        self.counted && matches!(OpenedBy::of(&self.point), OpenedBy::ThisNode { .. })
    }
}

/// The open connections and what is known of each.
#[derive(Default)]
pub(super) struct Connections {
    open: HashMap<ConnectionId, Facts>,
}

impl Connections {
    /// A connection to `peer` is open at `point`.
    pub(super) fn opened(&mut self, connection: ConnectionId, peer: PeerId, point: ConnectedPoint) {
        self.open.insert(
            connection,
            Facts {
                peer,
                point,
                node_verified: false,
                record: None,
                counted: false,
            },
        );
    }

    /// A node proof verified on `connection`.
    pub(super) fn node_verified(&mut self, connection: ConnectionId) -> Option<Authenticated> {
        self.open.get_mut(&connection)?.node_verified = true;
        self.complete(connection)
    }

    /// `record`, verified for the peer of `connection`, arrived on it.
    pub(super) fn identified(
        &mut self,
        connection: ConnectionId,
        record: PeerRecord,
    ) -> Option<Authenticated> {
        self.open.get_mut(&connection)?.record = Some(record);
        self.complete(connection)
    }

    /// `connection` is gone.
    pub(super) fn closed(&mut self, connection: ConnectionId) {
        self.open.remove(&connection);
    }

    /// Whether any connection to `peer` is open, whatever its class.
    pub(super) fn holds(&self, peer: PeerId) -> bool {
        self.open.values().any(|facts| facts.peer == peer)
    }

    /// Whether this node dialled an authenticated connection to `peer`. A
    /// connection the peer opened, or made this node open, proves nothing of the
    /// way to it.
    pub(super) fn holds_dialed(&self, peer: PeerId) -> bool {
        self.open
            .values()
            .any(|facts| facts.peer == peer && facts.dialed_and_counted())
    }

    /// Whether this node dialled any authenticated connection.
    pub(super) fn holds_any_dialed(&self) -> bool {
        self.open.values().any(Facts::dialed_and_counted)
    }

    /// How many distinct peers hold a counted connection.
    pub(super) fn authenticated_peers(&self) -> u32 {
        let peers: HashSet<PeerId> = self
            .open
            .values()
            .filter(|facts| facts.counted)
            .map(|facts| facts.peer)
            .collect();
        u32::try_from(peers.len()).unwrap_or(u32::MAX)
    }

    fn complete(&mut self, connection: ConnectionId) -> Option<Authenticated> {
        let facts = self.open.get_mut(&connection)?;
        if facts.counted || !facts.node_verified || facts.answered_by_another_peer() {
            return None;
        }
        let record = facts.record.take()?;
        facts.counted = true;
        Some(Authenticated {
            connection,
            peer: facts.peer,
            point: facts.point.clone(),
            record,
        })
    }
}

#[cfg(test)]
mod tests;
