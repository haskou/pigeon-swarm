// SPDX-License-Identifier: AGPL-3.0-only
//! The first-use rule (networks design, "Node address and authentication"): the id of a node is
//! learned once, from its authenticated handshake, and kept; a different id is refused until the
//! person accepts it.

use libp2p_identity::PeerId;
use multiaddr::Multiaddr;

use crate::{error::TransportError, port::NodeProbe};

use super::{ConnectFailure, KnownNode, NodeAddressError, NodeEndpoint, known::short_id};

/// A node that was reached and the id its handshake proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachedNode {
    known: KnownNode,
    first_use: bool,
    connected: Multiaddr,
}

impl ReachedNode {
    /// The node with its id, to be stored.
    #[must_use]
    pub const fn known(&self) -> &KnownNode {
        &self.known
    }

    /// The address of the connection whose handshake proved the id: an IP address and a port,
    /// the form a node can dial, where a typed name is the one a node cannot.
    #[must_use]
    pub const fn connected_address(&self) -> &Multiaddr {
        &self.connected
    }

    /// The connected address followed by `/p2p/<node id>`: the form that a node takes as a peer.
    #[must_use]
    pub fn peering_address(&self) -> String {
        format!("{}/p2p/{}", self.connected, self.known.peer_id())
    }

    /// Whether no id was pinned before: the person is shown the short id to compare.
    #[must_use]
    pub const fn first_use(&self) -> bool {
        self.first_use
    }
}

/// Why a node was not reached. Each way that a person can act on is its own variant; none
/// carries an address that a name resolved to. The failure in `Transport` is passed on as the
/// adapter gave it, so there that is the contract of the adapter, which [`ConnectFailure`] states;
/// the node in `DifferentNodeAnswered` is the one that the person typed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReachError {
    /// The connection was not made for a reason that the adapter told apart: a failed name
    /// lookup, a refused destination or a refused connection ([`ConnectFailure`]).
    #[error(transparent)]
    Connect(ConnectFailure),
    /// Any other failure of the connection: no answer in time, a failed handshake. The
    /// cause of a failed dial names its kind and holds no text of a foreign error.
    #[error(transparent)]
    Transport(TransportError),
    /// The node answered, and its address with the port and the id it proved is longer than
    /// a stored address can be.
    #[error(transparent)]
    Address(NodeAddressError),
    /// The node that answered proved another id than the one that is pinned. Nothing is stored
    /// until [`DifferentNode::accept_new_id`] is called.
    #[error("a different node answered")]
    DifferentNodeAnswered(Box<DifferentNode>),
}

/// A node with another id than the pinned one answered at an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentNode {
    pinned: PeerId,
    answered: KnownNode,
}

impl DifferentNode {
    /// The pinned id, shortened for a person to compare.
    #[must_use]
    pub fn pinned_short(&self) -> String {
        short_id(&self.pinned)
    }

    /// The id that answered, shortened for a person to compare.
    #[must_use]
    pub fn answered_short(&self) -> String {
        self.answered.short_id()
    }

    /// The explicit choice to trust the node that answered instead of the pinned one: the node to
    /// store from now on. The id is the one that the handshake of this answer proved.
    #[must_use]
    pub fn accept_new_id(self) -> KnownNode {
        self.answered
    }
}

/// Reaches `endpoint` and learns the id its handshake proves and the address that connected.
/// With no `pinned` id this is the first use: the id is learned and returned to be stored. With a
/// `pinned` id the node must prove that one, and any other is refused.
///
/// # Errors
/// [`ReachError::Connect`] when the connection failed for a reason that is told apart,
/// [`ReachError::Transport`] for any other failure to reach the node;
/// [`ReachError::DifferentNodeAnswered`] when it proves an id other than `pinned` (nothing is
/// stored and the connection is not used); [`ReachError::Address`] when the address with the id
/// it proved is too long to be stored.
pub async fn reach_node<P: NodeProbe>(
    probe: &P,
    endpoint: &NodeEndpoint,
    pinned: Option<PeerId>,
) -> Result<ReachedNode, ReachError> {
    let probed = probe
        .authenticated_node(endpoint)
        .await
        .map_err(reach_failure)?;
    let known =
        KnownNode::checked(endpoint.clone(), *probed.peer_id()).map_err(ReachError::Address)?;
    match pinned {
        Some(pinned) if pinned != *known.peer_id() => {
            Err(ReachError::DifferentNodeAnswered(Box::new(DifferentNode {
                pinned,
                answered: known,
            })))
        }
        _ => Ok(ReachedNode {
            known,
            first_use: pinned.is_none(),
            connected: probed.address().clone(),
        }),
    }
}

/// The state of a failed probe: the one that the adapter told apart, else the failure whole.
fn reach_failure(error: TransportError) -> ReachError {
    ConnectFailure::of(&error).map_or(ReachError::Transport(error), ReachError::Connect)
}
