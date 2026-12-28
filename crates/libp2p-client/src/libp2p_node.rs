// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter that speaks `/pigeon/mailbox/1` to a node over libp2p (TCP with TLS and
//! Yamux, or QUIC). It speaks no other version (ADR 0021 §2.12), and no code of this crate sends
//! `/pigeon/mailbox/0`.
//!
//! Each [`Libp2pNode`] owns one swarm with a fresh in-memory identity and one connection to one
//! node. The node peer id that goes into a signed proof is the one the handshake authenticated: the
//! address must end in `/p2p/<peer-id>`, libp2p refuses a node that proves another id, and no peer
//! id is ever taken from a message.
//!
//! The connection class is a type parameter ([`ClassU`] or [`ClassN`], ADR 0021 section 2.13):
//! `Libp2pNode<ClassU>` can register and read the device's own mailboxes and nothing else;
//! `Libp2pNode<ClassN>` can write into another mailbox, and fetch, close and read the temporary
//! linking bundle of a new device (`linking`, ADR 0025), and nothing else, so one connection never
//! carries both. Everything that comes back is already validated by `pigeon_net::mailbox_v1` (size
//! cap, exact field lengths, one canonical encoding) before it reaches this code.

use std::marker::PhantomData;

use libp2p::PeerId;
use pigeon_crypto::{
    admission_token::AdmissionToken,
    identity_records::device_list::RemoteDevice,
    mailbox_confirm_proof::MailboxConfirmProof,
    mailbox_key::MailboxKey,
    mailbox_proof::MailboxProofError,
    mailbox_read_proof::MailboxReadProof,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::{MailboxWriteProof, PutSigner},
};
use pigeon_net::mailbox_v1::{MailboxV1ClientCodec, WireRequest};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_id::MailboxId,
    mailbox_v1::{
        ChallengeRequest, ConfirmMailbox, Get, IntroBlobNames, IntroQueueKey, MailboxBlobDigests,
        Put, Register, RegistrationRecord, Request, Response, WriteProof, notify::NotifyKind,
    },
};

use pigeon_sdk::{
    error::TransportError,
    port::{NoticeEvent, NotifyError, OutboundNode, OwnMailboxNode, PutPermit, SendPermit},
};

use crate::{
    notify::mailbox_subscribe,
    offer::{NotifyFloors, mailbox_offer},
    resolve::Admission,
    transport::{Access, Connection},
};

use self::held::{Exchange, Slot};

pub(crate) mod held;
mod intro;
mod linking;

/// Class U of ADR 0021 section 2.13 (own, unnamed): the marker of a
/// [`Libp2pNode`] that serves the device's own mailboxes. It has no values.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::exhaustive_enums,
    reason = "uninhabited marker of the class U connection: it has no value, so no variant is added"
)]
pub enum ClassU {}

/// Class N of ADR 0021 section 2.13 (named or outbound): the marker of a
/// [`Libp2pNode`] that writes into another party's mailbox. It has no values.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::exhaustive_enums,
    reason = "uninhabited marker of the class N connection: it has no value, so no variant is added"
)]
pub enum ClassN {}

/// One authenticated connection to a node, speaking `/pigeon/mailbox/1`, of
/// the connection class `Class`.
pub struct Libp2pNode<Class> {
    connection: Connection<MailboxV1ClientCodec>,
    /// The read of the own source of this connection that a dropped call left out.
    read: Slot<MailboxV1ClientCodec, Subject>,
    /// The other exchange that a dropped call left out, at most one: with the read and the notify
    /// stream it takes the three streams of the connection (ADR 0021 section 2.14).
    beside: Slot<MailboxV1ClientCodec, Subject>,
    class: PhantomData<fn() -> Class>,
}

/// What an exchange that stays on the connection is for, by its public name.
#[derive(PartialEq, Eq)]
enum Subject {
    /// A read of the mailbox with this id.
    Mailbox(MailboxId),
    /// A confirm of these blobs of the mailbox with this id.
    MailboxConfirm(MailboxId, MailboxBlobDigests),
    /// A read of the intro queue with this key.
    Queue(IntroQueueKey),
    /// A confirm of these blobs of the intro queue with this key.
    Confirm(IntroQueueKey, IntroBlobNames),
    /// The delivery of this sealed blob into the intro queue of a device.
    Delivery(Box<RemoteDevice>, Vec<u8>),
}

impl<Class> Libp2pNode<Class> {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for the handshake. The
    /// connection has a peer id of its own. `floor` is the lowest version of the mailbox protocol
    /// that the connection accepts (ADR 0012 section 10.2, row V10): a node that serves nothing at
    /// or above it makes the first request fail with a cause that names the protocol and the
    /// floor. `notify` holds the lowest versions of the two notify protocols: a stream of a
    /// protocol whose floor is above this release is not opened. `admission` says who wrote
    /// `address` and judges every address a name in it resolves to. `access` is the network that
    /// the connection enters.
    ///
    /// # Errors
    /// [`TransportError`] for a floor above the version of this release, a malformed address, a
    /// failed or timed-out dial, a network that the node did not open.
    pub async fn connect_with_floors(
        address: &str,
        floor: u32,
        notify: NotifyFloors,
        admission: Admission,
        access: Access<'_>,
    ) -> Result<Self, TransportError> {
        let offer = mailbox_offer(floor).map_err(TransportError::connect)?;
        Ok(Self {
            connection: Connection::open(address, offer, admission, access)
                .await?
                .with_notify_floors(notify),
            read: Slot::empty(),
            beside: Slot::empty(),
            class: PhantomData,
        })
    }

    /// The bytes of the peer id this client presents on this connection. It is
    /// new for every connection, so two connections have two.
    #[must_use]
    pub fn client_peer_id(&self) -> Vec<u8> {
        self.connection.local_peer().to_bytes()
    }

    /// The bytes of the node's peer id, as the handshake proved it.
    #[must_use]
    pub fn node_peer_id(&self) -> Vec<u8> {
        self.connection.peer().to_bytes()
    }

    /// Asks the node for a one-time nonce for the purpose that `challenge`
    /// names (ADR 0021 section 2.4): the one request of every challenge.
    async fn challenge(
        &mut self,
        challenge: ChallengeRequest,
    ) -> Result<ChallengeNonce, TransportError> {
        let request = Request::Challenge(challenge);
        nonce_of(self.connection.request(request.into()).await?)
    }
}

/// The nonce of the answer to a challenge request.
fn nonce_of(response: Response) -> Result<ChallengeNonce, TransportError> {
    match response {
        Response::Challenge { nonce } => Ok(nonce),
        other => Err(unexpected(&other)),
    }
}

/// The answer that is not the expected kind, as an error.
fn unexpected(response: &Response) -> TransportError {
    match response {
        Response::Error(code) => TransportError::Rejected(*code),
        Response::TimestampRefused { node_time_ms } => TransportError::TimestampRefused {
            node_time_ms: *node_time_ms,
        },
        _ => TransportError::UnexpectedResponse,
    }
}

fn internal_proof_error<E>(_: E) -> TransportError {
    TransportError::Proof(MailboxProofError::Internal)
}

/// The signed record as the `Register` request carries it.
fn registration_record(record: &MailboxRegistration) -> RegistrationRecord {
    RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    }
}

/// The read of the own mailbox: a challenge, and a `Get` with the proof of the mailbox key.
struct MailboxRead<'a> {
    mailbox_key: &'a MailboxKey,
    mailbox_id: MailboxId,
}

impl<'a> MailboxRead<'a> {
    fn of(mailbox_key: &'a MailboxKey) -> Result<Self, TransportError> {
        let public_key = mailbox_key.public_key().map_err(internal_proof_error)?;
        Ok(Self {
            mailbox_key,
            mailbox_id: public_key.mailbox_id(),
        })
    }
}

impl Exchange<MailboxV1ClientCodec> for MailboxRead<'_> {
    type Number = ChallengeNonce;
    type Answer = Vec<Vec<u8>>;
    type Error = TransportError;

    fn number_request(&self) -> WireRequest {
        Request::Challenge(ChallengeRequest::MailboxRead(self.mailbox_id)).into()
    }

    fn number_of(response: Response) -> Result<ChallengeNonce, TransportError> {
        nonce_of(response)
    }

    fn signed(self, node: &PeerId, nonce: ChallengeNonce) -> Result<WireRequest, TransportError> {
        let proof = MailboxReadProof::sign(self.mailbox_key, &node.to_bytes(), &nonce)
            .map_err(TransportError::Proof)?;
        Ok(Request::Get(Get {
            mailbox_id: self.mailbox_id,
            auth_proof: *proof.as_bytes(),
            challenge_nonce: nonce,
        })
        .into())
    }

    fn answer_of(response: Response) -> Result<Vec<Vec<u8>>, TransportError> {
        match response {
            Response::Get { blobs } => Ok(blobs),
            other => Err(unexpected(&other)),
        }
    }
}

impl Libp2pNode<ClassU> {
    /// Sends `request` and reads the answer of a `Register`.
    async fn send_register(&mut self, request: Register) -> Result<(), TransportError> {
        match self
            .connection
            .request(Request::Register(request).into())
            .await?
        {
            Response::Register => Ok(()),
            other => Err(unexpected(&other)),
        }
    }
}

impl OwnMailboxNode for Libp2pNode<ClassU> {
    async fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.send_register(Register::without_token(registration_record(record)))
            .await
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        Some(Self::node_peer_id(self))
    }

    async fn register_admitted(
        &mut self,
        record: &MailboxRegistration,
        token: &AdmissionToken,
        _permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.send_register(Register {
            record: registration_record(record),
            admission_token: Some(token.to_wire()),
        })
        .await
    }

    async fn fetch(&mut self, mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        self.read.clear();
        self.fetch_on(mailbox_key).await
    }

    async fn fetch_on(&mut self, mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        let read = MailboxRead::of(mailbox_key)?;
        let subject = Subject::Mailbox(read.mailbox_id);
        self.read.go_on(&mut self.connection, subject, read).await
    }

    async fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        let mailbox_id = mailbox_key
            .public_key()
            .map_err(internal_proof_error)?
            .mailbox_id();
        // The statement is built and signed in `pigeon-crypto`: no challenge,
        // no node peer id (ADR 0021 section 2.11).
        let proof = MailboxConfirmProof::sign(mailbox_key, confirm_ts_ms, digests)
            .map_err(TransportError::Proof)?;
        let request = Request::ConfirmMailbox(ConfirmMailbox {
            mailbox_id,
            confirm_ts_ms,
            digests: digests.clone(),
            signature: *proof.as_bytes(),
        });
        let subject = Subject::MailboxConfirm(mailbox_id, digests.clone());
        match self
            .beside
            .go_on_signed(&mut self.connection, subject, request.into())
            .await?
        {
            Response::ConfirmMailbox => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    async fn subscribe_mailbox(&mut self, mailbox_key: &MailboxKey) -> Result<(), NotifyError> {
        self.connection
            .subscribe(NotifyKind::Mailbox, |nonce, node_peer_id| {
                mailbox_subscribe(mailbox_key, nonce, node_peer_id)
            })
            .await
    }

    async fn next_mailbox_notice(&mut self) -> NoticeEvent {
        self.connection.next_notice().await
    }
}

impl OutboundNode for Libp2pNode<ClassN> {
    async fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> Result<(), TransportError> {
        let proof = MailboxWriteProof::sign(write_key, mailbox, timestamp_ms, &blob)
            .map_err(TransportError::Proof)?;
        let request = Request::Put(Put {
            mailbox_id: *mailbox,
            blob,
            replica: false,
            proof: WriteProof {
                timestamp_ms: proof.timestamp_ms(),
                signature: *proof.signature().as_bytes(),
            },
        });
        match self.connection.request(request.into()).await? {
            Response::Put => Ok(()),
            other => Err(unexpected(&other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_proto::mailbox_v1::ErrorCode;

    use super::*;

    #[test]
    fn a_refusal_code_becomes_a_rejection_carrying_the_code() {
        assert_eq!(
            unexpected(&Response::Error(ErrorCode::Denied)),
            TransportError::Rejected(ErrorCode::Denied)
        );
    }

    #[test]
    fn a_timestamp_refusal_carries_the_node_time() {
        assert_eq!(
            unexpected(&Response::TimestampRefused { node_time_ms: 42 }),
            TransportError::TimestampRefused { node_time_ms: 42 }
        );
    }

    #[test]
    fn an_answer_of_another_kind_is_unexpected() {
        assert_eq!(
            unexpected(&Response::Put),
            TransportError::UnexpectedResponse
        );
    }
}

/// The confirms against a responder that denies them.
#[cfg(test)]
mod confirm_tests;
#[cfg(test)]
mod test_scene;
