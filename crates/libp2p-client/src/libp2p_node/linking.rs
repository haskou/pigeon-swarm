// SPDX-License-Identifier: AGPL-3.0-only
//! The device-linking requests of `/pigeon/mailbox/1` on a class N connection
//! (ADR 0025 section 2.5; the intro requests of ADR 0021 section 2.7): publish,
//! fetch and close the temporary bundle, and reserve, put, read and confirm the
//! temporary intro queue.
//!
//! The adapter only builds requests and checks the kind of the answer; the
//! node-bound proofs are signed by `pigeon-crypto` from the temporary identity
//! (`sign_linking_close`, `sign_intro_read`, `sign_linking_confirm`), over the
//! peer id the handshake of this connection proved. Everything that comes back was validated by
//! `pigeon_net::mailbox_v1` (size cap, exact lengths, canonical encoding)
//! before it reaches this code, and a fetched bundle is still unverified bytes.

use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    identity_records::linking_bundle::{
        temporary::TemporaryIdentity,
        verified::{LINKING_DEVICE_ID, VerifiedLinkingBundle},
    },
    intro_queue_key::intro_queue_key,
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, CloseLinking, ConfirmLinkingIntro, FetchLinkingBundle, IntroBlobNames,
        IntroQueueKey, IntroTicket, LinkingBundleBytes, PutIntro, ReadIntro, Request, ReserveIntro,
        Response,
    },
};

use pigeon_sdk::{
    error::TransportError,
    port::{LinkingConnector, LinkingNode, SendPermit},
};

use super::{ClassN, Libp2pConnector, Libp2pNode, unexpected};

impl LinkingConnector for Libp2pConnector {
    type Node = Libp2pNode<ClassN>;

    async fn connect_linking(&self, address: &str) -> Result<Libp2pNode<ClassN>, TransportError> {
        Libp2pNode::connect(address).await
    }
}

impl Libp2pNode<ClassN> {
    /// Asks for a one-time nonce for `request`, a `Challenge` of the intro
    /// read or the linking close purpose.
    async fn linking_challenge(
        &mut self,
        challenge: ChallengeRequest,
    ) -> Result<ChallengeNonce, TransportError> {
        match self
            .connection
            .request(Request::Challenge(challenge).into())
            .await?
        {
            Response::Challenge { nonce } => Ok(nonce),
            other => Err(unexpected(&other)),
        }
    }
}

/// The intro queue key of the temporary id of `identity` and the
/// temporary device id, the subject of both challenges.
fn queue_key_of(identity: &TemporaryIdentity) -> IntroQueueKey {
    intro_queue_key(identity.temporary_id().as_bytes(), LINKING_DEVICE_ID)
}

impl LinkingNode for Libp2pNode<ClassN> {
    fn node_peer_id(&self) -> Vec<u8> {
        Self::node_peer_id(self)
    }

    async fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> Result<(), TransportError> {
        let request = Request::PublishLinkingBundle(bundle.to_wire());
        match self.connection.request(request.into()).await? {
            Response::PublishLinkingBundle => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    async fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<LinkingBundleBytes, TransportError> {
        let request = Request::FetchLinkingBundle(FetchLinkingBundle {
            account_id: *account_id,
        });
        match self.connection.request(request.into()).await? {
            Response::FetchLinkingBundle { bundle } => Ok(bundle),
            other => Err(unexpected(&other)),
        }
    }

    async fn close_linking(&mut self, identity: &TemporaryIdentity) -> Result<(), TransportError> {
        let nonce = self
            .linking_challenge(ChallengeRequest::LinkingClose(queue_key_of(identity)))
            .await?;
        let proof = identity
            .sign_linking_close(&Self::node_peer_id(self), &nonce)
            .map_err(TransportError::Proof)?;
        let request = Request::CloseLinking(CloseLinking {
            account_id: *identity.temporary_id().as_bytes(),
            auth_proof: *proof.as_bytes(),
            challenge_nonce: nonce,
        });
        match self.connection.request(request.into()).await? {
            Response::CloseLinking => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    async fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        _permit: SendPermit<'_>,
    ) -> Result<IntroTicket, TransportError> {
        let request = Request::ReserveIntro(ReserveIntro {
            account_id: *bundle.temporary_id().as_bytes(),
            device_id: LINKING_DEVICE_ID,
        });
        match self.connection.request(request.into()).await? {
            Response::ReserveIntro { ticket } => Ok(ticket),
            other => Err(unexpected(&other)),
        }
    }

    async fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        let request = Request::PutIntro(PutIntro {
            account_id: *bundle.temporary_id().as_bytes(),
            device_id: LINKING_DEVICE_ID,
            ticket,
            blob,
        });
        match self.connection.request(request.into()).await? {
            Response::PutIntro => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    async fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let nonce = self
            .linking_challenge(ChallengeRequest::IntroRead(queue_key_of(identity)))
            .await?;
        let proof = identity
            .sign_intro_read(&Self::node_peer_id(self), &nonce)
            .map_err(TransportError::Proof)?;
        let request = Request::ReadIntro(ReadIntro {
            account_id: *identity.temporary_id().as_bytes(),
            device_id: LINKING_DEVICE_ID,
            auth_proof: *proof.as_bytes(),
            challenge_nonce: nonce,
        });
        match self.connection.request(request.into()).await? {
            // The names the node sent are dropped on purpose: the caller names
            // each blob from its bytes (`LinkingNode::read_linking_intro`).
            Response::ReadIntro { blobs, names: _ } => Ok(blobs),
            other => Err(unexpected(&other)),
        }
    }

    async fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> Result<(), TransportError> {
        // The nonce of the read is spent: the confirm redeems one of its own.
        let nonce = self
            .linking_challenge(ChallengeRequest::IntroRead(queue_key_of(identity)))
            .await?;
        let proof = identity
            .sign_linking_confirm(&Self::node_peer_id(self), &nonce, names)
            .map_err(TransportError::Proof)?;
        let request = Request::ConfirmLinkingIntro(ConfirmLinkingIntro {
            account_id: *identity.temporary_id().as_bytes(),
            names: names.clone(),
            auth_proof: *proof.as_bytes(),
            challenge_nonce: nonce,
        });
        match self.connection.request(request.into()).await? {
            Response::ConfirmLinkingIntro => Ok(()),
            other => Err(unexpected(&other)),
        }
    }
}
