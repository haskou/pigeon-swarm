// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter that speaks `/pigeon/mailbox/0` to a node over libp2p (TCP or
//! QUIC, Noise, Yamux).
//!
//! Each [`Libp2pNode`] owns one swarm with a fresh in-memory identity and one
//! connection to one node. The node peer id that goes into a signed proof is
//! the one the handshake authenticated: the address must end in
//! `/p2p/<peer-id>`, libp2p refuses a node that proves another id, and no peer
//! id is ever taken from a message.

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_proto::{
    challenge::{ChallengeNonce, ChallengeRequest, get_proof_message, register_proof_message},
    mailbox::{Get, MailboxId, Put, Register, Request, Response},
};

use crate::{
    error::TransportError,
    mailbox_codec::{MailboxCodec, protocol},
    port::{MailboxNode, NodeConnector},
    transport::Connection,
};

/// Opens libp2p connections to nodes.
#[derive(Debug, Default, Clone, Copy)]
pub struct Libp2pConnector;

impl NodeConnector for Libp2pConnector {
    type Node = Libp2pNode;

    async fn connect(&self, address: &str) -> Result<Libp2pNode, TransportError> {
        Libp2pNode::connect(address).await
    }
}

/// One authenticated connection to a node, speaking `/pigeon/mailbox/0`.
pub struct Libp2pNode {
    connection: Connection<MailboxCodec>,
}

impl Libp2pNode {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for
    /// the handshake.
    ///
    /// # Errors
    /// [`TransportError`] for a malformed address, a failed or timed-out dial.
    pub async fn connect(address: &str) -> Result<Self, TransportError> {
        Ok(Self {
            connection: Connection::open(address, protocol()).await?,
        })
    }

    /// Asks the node for a one-time nonce to sign for `mailbox`.
    async fn challenge(&mut self, mailbox: &MailboxId) -> Result<ChallengeNonce, TransportError> {
        let request = Request::Challenge(ChallengeRequest {
            mailbox_id: *mailbox,
        });
        match self.connection.request(request).await? {
            Response::Challenge { nonce } => Ok(nonce),
            other => Err(unexpected(&other)),
        }
    }

    /// The bytes of the node's peer id, for the proofs bound to this node.
    fn node_bytes(&self) -> Vec<u8> {
        self.connection.peer().to_bytes()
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
        let message = register_proof_message(&self.node_bytes(), mailbox, &public_key, &nonce)
            .map_err(proof_error)?;
        let proof = key.sign(&message).map_err(proof_error)?.as_bytes().to_vec();
        let request = Request::Register(Register {
            mailbox_id: *mailbox,
            public_key,
            proof,
            challenge_nonce: nonce,
        });
        match self.connection.request(request).await? {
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
        match self.connection.request(request).await? {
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
            get_proof_message(&self.node_bytes(), mailbox, &nonce).map_err(proof_error)?;
        let proof = key.sign(&message).map_err(proof_error)?.as_bytes().to_vec();
        let request = Request::Get(Get {
            mailbox_id: *mailbox,
            auth_proof: proof,
            challenge_nonce: nonce,
        });
        match self.connection.request(request).await? {
            Response::Get { blobs } => Ok(blobs),
            other => Err(unexpected(&other)),
        }
    }
}
