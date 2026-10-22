// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter that speaks `/pigeon/mailbox/0` to a node over libp2p (TCP or
//! QUIC, Noise, Yamux).
//!
//! Each [`Libp2pNode`] owns one swarm with a fresh in-memory identity and one
//! connection to one node. The node peer id that goes into a signed proof is
//! the one the handshake authenticated: the address must end in
//! `/p2p/<peer-id>`, libp2p refuses a node that proves another id, and no peer
//! id is ever taken from a message.

use std::time::Duration;

use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    multiaddr::Protocol,
    noise,
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_proto::{
    challenge::{ChallengeNonce, ChallengeRequest, get_proof_message, register_proof_message},
    mailbox::{Get, MailboxId, Put, Register, Request, Response},
};

use crate::{
    error::TransportError,
    mailbox_codec::{MailboxCodec, protocol},
    port::{MailboxNode, NodeConnector},
};

/// How long one connection attempt or one request may take. A request can
/// carry a 256 KiB blob.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an idle connection is kept; a receiver polls well inside this.
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Opens libp2p connections to nodes.
#[derive(Debug, Default, Clone, Copy)]
pub struct Libp2pConnector;

impl NodeConnector for Libp2pConnector {
    type Node = Libp2pNode;

    async fn connect(&self, address: &str) -> Result<Libp2pNode, TransportError> {
        Libp2pNode::connect(address).await
    }
}

/// One authenticated connection to a node.
pub struct Libp2pNode {
    swarm: Swarm<request_response::Behaviour<MailboxCodec>>,
    /// The node's peer id, proven by the handshake of this connection.
    peer: PeerId,
}

/// The peer id at the end of `/p2p/<peer-id>`.
fn peer_of(address: &Multiaddr) -> Option<PeerId> {
    match address.iter().last() {
        Some(Protocol::P2p(peer)) => Some(peer),
        _ => None,
    }
}

fn build_swarm() -> Result<Swarm<request_response::Behaviour<MailboxCodec>>, TransportError> {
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
                [(protocol(), ProtocolSupport::Outbound)],
                request_response::Config::default().with_request_timeout(OPERATION_TIMEOUT),
            )
        })
        .map_err(|error| build(&error))?
        .with_swarm_config(|config| config.with_idle_connection_timeout(IDLE_CONNECTION_TIMEOUT))
        .build();
    Ok(swarm)
}

impl Libp2pNode {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for
    /// the handshake.
    ///
    /// # Errors
    /// [`TransportError`] for a malformed address, a failed or timed-out dial.
    pub async fn connect(address: &str) -> Result<Self, TransportError> {
        let address: Multiaddr = address
            .parse()
            .map_err(|_| TransportError::InvalidAddress)?;
        let peer = peer_of(&address).ok_or(TransportError::InvalidAddress)?;
        let mut swarm = build_swarm()?;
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

    /// Sends one request and waits for its response.
    async fn request(&mut self, request: Request) -> Result<Response, TransportError> {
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

    /// Asks the node for a one-time nonce to sign for `mailbox`.
    async fn challenge(&mut self, mailbox: &MailboxId) -> Result<ChallengeNonce, TransportError> {
        let request = Request::Challenge(ChallengeRequest {
            mailbox_id: *mailbox,
        });
        match self.request(request).await? {
            Response::Challenge { nonce } => Ok(nonce),
            other => Err(unexpected(&other)),
        }
    }
}

/// Maps an answer that is not the expected kind to an error.
fn unexpected(response: &Response) -> TransportError {
    match response {
        Response::Error(code) => TransportError::Rejected(*code),
        _ => TransportError::UnexpectedResponse,
    }
}

fn proof_error(error: impl std::fmt::Display) -> TransportError {
    TransportError::Proof(error.to_string())
}

impl MailboxNode for Libp2pNode {
    async fn register(
        &mut self,
        mailbox: &MailboxId,
        key: &DeviceAuthKey,
    ) -> Result<(), TransportError> {
        let nonce = self.challenge(mailbox).await?;
        let public_key = key.public_key().map_err(proof_error)?.serialize();
        let message = register_proof_message(&self.peer.to_bytes(), mailbox, &public_key, &nonce)
            .map_err(proof_error)?;
        let proof = key.sign(&message).map_err(proof_error)?.as_bytes().to_vec();
        let request = Request::Register(Register {
            mailbox_id: *mailbox,
            public_key,
            proof,
            challenge_nonce: nonce,
        });
        match self.request(request).await? {
            Response::Register => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    async fn put(&mut self, mailbox: &MailboxId, blob: Vec<u8>) -> Result<(), TransportError> {
        let request = Request::Put(Put {
            mailbox_id: *mailbox,
            blob,
            replica: false,
        });
        match self.request(request).await? {
            Response::Put => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    async fn fetch(
        &mut self,
        mailbox: &MailboxId,
        key: &DeviceAuthKey,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let nonce = self.challenge(mailbox).await?;
        let message =
            get_proof_message(&self.peer.to_bytes(), mailbox, &nonce).map_err(proof_error)?;
        let proof = key.sign(&message).map_err(proof_error)?.as_bytes().to_vec();
        let request = Request::Get(Get {
            mailbox_id: *mailbox,
            auth_proof: proof,
            challenge_nonce: nonce,
        });
        match self.request(request).await? {
            Response::Get { blobs } => Ok(blobs),
            other => Err(unexpected(&other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_address_without_a_peer_id_is_refused() {
        let result = Libp2pNode::connect("/ip4/127.0.0.1/tcp/4001").await;
        assert_eq!(result.err(), Some(TransportError::InvalidAddress));
    }

    #[tokio::test]
    async fn a_text_that_is_not_a_multiaddr_is_refused() {
        let result = Libp2pNode::connect("node1:4001").await;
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
