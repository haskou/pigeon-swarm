// SPDX-License-Identifier: AGPL-3.0-only
//! The orders of the owner to pull an object from other nodes (ADR 0009 section 2.10). A command
//! writes one into the database of the objects, and the running node looks for it there. Nothing
//! that arrives from a network writes one.

use pigeon_net::forwarding::names_a_forwarder;
use pigeon_platform::key_files::NodeInstanceName;
use pigeon_proto::{block_protocol::ObjectUnavailable, object_manifest::ObjectRoot};

use super::{ObjectStore, ObjectStoreError};
use crate::{config::PeerAddr, relay::circuit_dials::is_behind_a_relay};

/// The most addresses of one order.
pub const MAX_PULL_PEERS: usize = 8;

/// The most orders that wait, over all networks of the node, beside the one pull that runs.
pub const MAX_WAITING_PULLS: usize = 16;

/// The nodes that an order names: 1 to [`MAX_PULL_PEERS`] addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullPeers(Vec<PeerAddr>);

/// Why the addresses of an order are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PullPeersError {
    /// No address, or too many.
    #[error("a pull needs 1 to {MAX_PULL_PEERS} addresses")]
    Count,
    /// An address names a relay, and no node there that could forward for its target.
    #[error(
        "an address behind a relay must be <IP address of the relay>/p2p/<relay>/p2p-circuit/p2p/\
         <node>, and only on the public network"
    )]
    Relayed,
}

impl PullPeers {
    /// The nodes at `peers`.
    ///
    /// # Errors
    /// [`PullPeersError`].
    pub fn new(peers: Vec<PeerAddr>) -> Result<Self, PullPeersError> {
        if !(1..=MAX_PULL_PEERS).contains(&peers.len()) {
            return Err(PullPeersError::Count);
        }
        let is_refused = |peer: &PeerAddr| {
            is_behind_a_relay(&peer.addr) && !names_a_forwarder(&peer.addr, &peer.peer_id)
        };
        if peers.iter().any(is_refused) {
            return Err(PullPeersError::Relayed);
        }
        Ok(Self(peers))
    }

    /// The same nodes for a private network, which has no relay.
    ///
    /// # Errors
    /// [`PullPeersError::Relayed`] when one is behind a relay.
    pub fn without_relays(self) -> Result<Self, PullPeersError> {
        if self.0.iter().any(|peer| is_behind_a_relay(&peer.addr)) {
            return Err(PullPeersError::Relayed);
        }
        Ok(self)
    }

    /// The addresses, in the order that the owner gave.
    #[must_use]
    pub fn as_slice(&self) -> &[PeerAddr] {
        &self.0
    }
}

/// An object that the owner wants, and the nodes that may have it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullOrder {
    /// The instance of the network that gets the object.
    pub network: NodeInstanceName,
    /// The object.
    pub root: ObjectRoot,
    /// The nodes to ask.
    pub peers: PullPeers,
}

/// Where the object of an order stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullState {
    /// The order waits for the node. It counts no byte.
    Ordered,
    /// The node fetches the blocks. Their bytes count.
    Pulling,
    /// The object is whole on the disk.
    Held {
        /// Its length.
        object_len: u64,
    },
    /// The pull ended without the object. The blocks that came stay for a new order.
    Failed(PullFailure),
}

/// Why a pull ended without the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PullFailure {
    /// No node could give the object, or the rest of it.
    #[error(transparent)]
    Unavailable(ObjectUnavailable),
    /// The object does not fit under the cap. No block was asked for.
    #[error("the object needs {needed} bytes and the store cap leaves {free}")]
    OverCap {
        /// What the object counts.
        needed: u64,
        /// What the cap leaves beside every other object.
        free: u64,
    },
    /// What the object counts has no number of 64 bits. No block was asked for.
    #[error("the object is too long for the store")]
    TooLong,
    /// The disk is full, or a write failed.
    #[error("the node could not write the object to its disk")]
    Disk,
}

/// Why an order was not written.
#[derive(Debug, thiserror::Error)]
pub enum PullOrderError {
    /// Too many orders wait already.
    #[error("{MAX_WAITING_PULLS} pulls wait already")]
    TooMany,
    /// The store failed.
    #[error("cannot write the order")]
    Store(#[from] ObjectStoreError),
}

impl ObjectStore {
    /// Writes `order` for the running node, behind every order that waits. An object that is
    /// held, waits or is on its way takes no second place.
    ///
    /// # Errors
    /// [`PullOrderError`]; nothing is written then.
    pub fn order_pull(&self, order: &PullOrder) -> Result<(), PullOrderError> {
        if self.rows.order(order)? {
            Ok(())
        } else {
            Err(PullOrderError::TooMany)
        }
    }

    /// Where the object `root` of `network` stands, or `None` without a row for it.
    ///
    /// # Errors
    /// [`ObjectStoreError`] when the row cannot be read.
    pub fn pull_state(
        &self,
        network: &NodeInstanceName,
        root: &ObjectRoot,
    ) -> Result<Option<PullState>, ObjectStoreError> {
        self.rows.pull_state(network, root)
    }

    /// The order that the node works on next: the pull that a stop of the node cut off, or the
    /// oldest order that waits.
    ///
    /// # Errors
    /// [`ObjectStoreError`] when the rows cannot be read.
    pub fn next_pull(&self) -> Result<Option<PullOrder>, ObjectStoreError> {
        self.rows.next_pull()
    }
}
