// SPDX-License-Identifier: AGPL-3.0-only
//! The peers that this node is connected to: those with a direct connection. One that is
//! reached only through a relay is not connected, so its direct address is still dialed
//! (networks design section 4.3.5).

use std::collections::{HashMap, HashSet};

use libp2p::{PeerId, swarm::ConnectionId};

/// The direct connections of each peer. One entry per open connection, which the
/// connection gate bounds.
#[derive(Default)]
pub(super) struct ConnectedPeers {
    direct: HashMap<PeerId, HashSet<ConnectionId>>,
}

impl ConnectedPeers {
    /// Whether `peer` has a direct connection.
    pub(super) fn contains(&self, peer: &PeerId) -> bool {
        self.direct.contains_key(peer)
    }

    /// The direct connections of `peer`.
    pub(super) fn connections(&self, peer: &PeerId) -> impl Iterator<Item = ConnectionId> {
        self.direct.get(peer).into_iter().flatten().copied()
    }

    /// The direct `connection` to `peer` is up. `true` for the first one of the peer.
    pub(super) fn opened(&mut self, peer: PeerId, connection: ConnectionId) -> bool {
        let first = !self.contains(&peer);
        self.direct.entry(peer).or_default().insert(connection);
        first
    }

    /// `connection` to `peer` is gone. `true` when it was the last direct one of the peer;
    /// a relayed one was never counted.
    pub(super) fn closed(&mut self, peer: &PeerId, connection: ConnectionId) -> bool {
        let Some(open) = self.direct.get_mut(peer) else {
            return false;
        };
        open.remove(&connection);
        let last = open.is_empty();
        if last {
            self.direct.remove(peer);
        }
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_is_connected_from_its_first_direct_connection_to_its_last() {
        let [peer, other] = [PeerId::random(), PeerId::random()];
        let id = ConnectionId::new_unchecked;
        let mut connected = ConnectedPeers::default();

        assert!(connected.opened(peer, id(1)));
        assert!(!connected.opened(peer, id(2)));
        assert!(connected.contains(&peer));
        assert!(!connected.contains(&other));

        assert!(!connected.closed(&peer, id(3)), "a relayed one of the peer");
        assert!(!connected.closed(&other, id(1)), "a peer with none");
        assert!(!connected.closed(&peer, id(1)));
        assert!(connected.contains(&peer));
        assert!(connected.closed(&peer, id(2)));
        assert!(!connected.contains(&peer));
        assert!(!connected.closed(&peer, id(2)), "it is told once");
    }
}
