// SPDX-License-Identifier: AGPL-3.0-only
//! One authenticated `libp2p` connection to one node, for any request-response
//! protocol of the node: the mailbox protocol ([`crate::libp2p_node`]) and the
//! directory protocol ([`crate::directory_node`]) share it.
//!
//! Each [`Connection`] owns one swarm with a fresh in-memory identity and one
//! connection to one node. The node peer id that goes into a signed proof is
//! the one the handshake authenticated: the address must end in
//! `/p2p/<peer-id>`, libp2p refuses a node that proves another id, and no peer
//! id is ever taken from a message.

use std::time::Duration;

use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    multiaddr::Protocol,
    noise,
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};

use crate::error::TransportError;

/// How long one connection attempt or one request may take. A mailbox request
/// can carry a 256 KiB blob.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an idle connection is kept; a receiver polls well inside this.
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// A request-response codec this connection can carry.
pub(crate) trait ClientCodec:
    request_response::Codec<Protocol = StreamProtocol> + Default + Clone + Send + 'static
where
    <Self as request_response::Codec>::Request: Send,
    <Self as request_response::Codec>::Response: Send,
{
}

impl<T> ClientCodec for T
where
    T: request_response::Codec<Protocol = StreamProtocol> + Default + Clone + Send + 'static,
    T::Request: Send,
    T::Response: Send,
{
}

/// The peer id at the end of `/p2p/<peer-id>`.
fn peer_of(address: &Multiaddr) -> Option<PeerId> {
    match address.iter().last() {
        Some(Protocol::P2p(peer)) => Some(peer),
        _ => None,
    }
}

/// An authenticated connection to one node that speaks the protocol of `C`.
pub(crate) struct Connection<C: ClientCodec> {
    swarm: Swarm<request_response::Behaviour<C>>,
    /// The node's peer id, proven by the handshake of this connection.
    peer: PeerId,
}

impl<C: ClientCodec> Connection<C> {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for
    /// the handshake. `protocol` is the one this connection speaks.
    ///
    /// # Errors
    /// [`TransportError`] for a malformed address, a failed or timed-out dial.
    pub(crate) async fn open(
        address: &str,
        protocol: StreamProtocol,
    ) -> Result<Self, TransportError> {
        let address: Multiaddr = address
            .parse()
            .map_err(|_| TransportError::InvalidAddress)?;
        let peer = peer_of(&address).ok_or(TransportError::InvalidAddress)?;
        let mut swarm = build_swarm::<C>(protocol)?;
        swarm
            .dial(address)
            .map_err(|error| TransportError::Connect(error.to_string()))?;
        tokio::time::timeout(OPERATION_TIMEOUT, async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == peer => {
                        return Ok(());
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        return Err(TransportError::Connect(error.to_string()));
                    }
                    _ => {}
                }
            }
        })
        .await
        .map_err(|_| TransportError::TimedOut)??;
        Ok(Self { swarm, peer })
    }

    /// The node's peer id, as the handshake of this connection proved it.
    pub(crate) const fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// The peer id this client presents on this connection. It is made fresh
    /// for the connection and shared with no other (ADR 0018 option A, ADR 0021
    /// section 2.13), so the node cannot link two connections by it.
    pub(crate) fn local_peer(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// Sends one request and waits for its response.
    ///
    /// # Errors
    /// [`TransportError::Request`] when the stream fails, [`TransportError::TimedOut`]
    /// when the node does not answer in time.
    pub(crate) async fn request(
        &mut self,
        request: C::Request,
    ) -> Result<C::Response, TransportError> {
        let id = self.swarm.behaviour_mut().send_request(&self.peer, request);
        tokio::time::timeout(OPERATION_TIMEOUT, async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        message:
                            request_response::Message::Response {
                                request_id,
                                response,
                            },
                        ..
                    }) if request_id == id => return Ok(response),
                    SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                        request_id,
                        error,
                        ..
                    }) if request_id == id => {
                        return Err(TransportError::Request(error.to_string()));
                    }
                    _ => {}
                }
            }
        })
        .await
        .map_err(|_| TransportError::TimedOut)?
    }
}

/// Builds a swarm with a fresh identity that speaks one request-response protocol over TCP.
fn build_swarm<C: ClientCodec>(
    protocol: StreamProtocol,
) -> Result<Swarm<request_response::Behaviour<C>>, TransportError> {
    let build = |error: &dyn std::fmt::Display| TransportError::Build(error.to_string());
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|error| build(&error))?
        .with_quic()
        .with_behaviour(|_| {
            request_response::Behaviour::new(
                [(protocol, ProtocolSupport::Outbound)],
                request_response::Config::default().with_request_timeout(OPERATION_TIMEOUT),
            )
        })
        .map_err(|error| build(&error))?
        .with_swarm_config(|config| config.with_idle_connection_timeout(IDLE_CONNECTION_TIMEOUT))
        .build();
    Ok(swarm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pigeon_net::mailbox_v1::{MailboxV1ClientCodec, protocol};

    #[tokio::test]
    async fn an_address_without_a_peer_id_is_refused() {
        let result =
            Connection::<MailboxV1ClientCodec>::open("/ip4/127.0.0.1/tcp/4001", protocol()).await;
        assert_eq!(result.err(), Some(TransportError::InvalidAddress));
    }

    #[tokio::test]
    async fn a_text_that_is_not_a_multiaddr_is_refused() {
        let result = Connection::<MailboxV1ClientCodec>::open("node1:4001", protocol()).await;
        assert_eq!(result.err(), Some(TransportError::InvalidAddress));
    }

    #[test]
    fn the_peer_id_is_read_from_the_address_suffix() {
        let peer = PeerId::random();
        let address: Multiaddr = format!("/ip4/10.0.0.1/tcp/4001/p2p/{peer}")
            .parse()
            .unwrap();
        assert_eq!(peer_of(&address), Some(peer));
    }
}
