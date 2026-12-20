// SPDX-License-Identifier: AGPL-3.0-only
//! One round of bootstrap dials from one source, as a pure state: which dials
//! are in flight, whether one of them authenticated, and which peers did not
//! answer. The clock is an argument and nothing here does I/O.

use std::collections::HashMap;

use libp2p::{PeerId, swarm::ConnectionId};

/// Where a round takes its addresses from, in the order they are tried
/// (networks design section 4.3.1: the peer cache, then the addresses of an
/// invitation). The later sources, mDNS, the rendezvous point and peer
/// exchange, join this list when they are built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    /// The peers this node proved on connections it opened.
    Cache,
    /// The addresses of the invitation the node started with.
    Invitation,
}

impl Source {
    /// The source that is tried when this one gave no authenticated peer.
    pub(super) const fn following(self) -> Option<Self> {
        match self {
            Self::Cache => Some(Self::Invitation),
            Self::Invitation => None,
        }
    }
}

/// What a finished round found.
pub(super) struct Outcome {
    pub(super) source: Source,
    /// Whether any dial of the round ended in an authenticated peer.
    pub(super) authenticated: bool,
    /// The peers whose dial failed or timed out.
    pub(super) failed: Vec<PeerId>,
}

/// The dials of one round.
pub(super) struct Round {
    source: Source,
    started_ms: u64,
    pending: HashMap<ConnectionId, PeerId>,
    failed: Vec<PeerId>,
    authenticated: bool,
}

impl Round {
    pub(super) fn new(source: Source, started_ms: u64) -> Self {
        Self {
            source,
            started_ms,
            pending: HashMap::new(),
            failed: Vec::new(),
            authenticated: false,
        }
    }

    /// The dial `connection` to `peer` is in flight.
    pub(super) fn dialing(&mut self, connection: ConnectionId, peer: PeerId) {
        self.pending.insert(connection, peer);
    }

    /// Whether `connection` is a dial of this round that has not ended.
    pub(super) fn owns(&self, connection: ConnectionId) -> bool {
        self.pending.contains_key(&connection)
    }

    /// The dial `connection` ended in an authenticated peer.
    pub(super) fn authenticated(&mut self, connection: ConnectionId) {
        if self.pending.remove(&connection).is_some() {
            self.authenticated = true;
        }
    }

    /// The dial `connection` failed, or closed before it authenticated.
    pub(super) fn failed(&mut self, connection: ConnectionId) {
        if let Some(peer) = self.pending.remove(&connection) {
            self.failed.push(peer);
        }
    }

    /// The dial `connection` was refused before it started: it is neither a
    /// success nor a failure of its peer.
    pub(super) fn not_started(&mut self, connection: ConnectionId) {
        self.pending.remove(&connection);
    }

    /// Fails every dial still in flight when `timeout_ms` have passed since
    /// the round started.
    pub(super) fn expire(&mut self, now_ms: u64, timeout_ms: u64) {
        if now_ms.saturating_sub(self.started_ms) < timeout_ms {
            return;
        }
        self.failed
            .extend(self.pending.drain().map(|(_, peer)| peer));
    }

    /// Whether no dial of the round is in flight.
    pub(super) fn is_settled(&self) -> bool {
        self.pending.is_empty()
    }

    pub(super) fn into_outcome(self) -> Outcome {
        Outcome {
            source: self.source,
            authenticated: self.authenticated,
            failed: self.failed,
        }
    }
}

#[cfg(test)]
mod tests;
