// SPDX-License-Identifier: AGPL-3.0-only
//! The intro requests of `/pigeon/mailbox/1` on a class N connection (ADR 0021 section 2.7): leave
//! a blob in the intro queue of a contact's device, and read the intro queue of the own device. The
//! temporary queue of a device being linked has its own calls in `linking`.
//!
//! What this module guarantees:
//! - The account and device id of a request come from a [`RemoteDevice`] (the active holder of an
//!   id in a verified `DeviceList`) when sending and from an [`OwnIntroQueue`] when reading, and
//!   only the request builders read them: a request cannot name any other device.
//! - One ticket serves one blob: it is a local of [`send_intro`], or lies in the one delivery that
//!   waits over calls, and is taken and spent on the same connection, never returned or spent
//!   twice. A blob no node would store is refused before the ticket is taken (section 2.7, step 2).
//! - Every refusal maps to the variant a sender needs; no error keeps the blob, the ticket or a
//!   proof.
//! - A read is proved over the peer id the handshake proved, answers go only through the capped
//!   codec of `pigeon_net::mailbox_v1`, and a refusal is an error, never an empty answer.

use libp2p::PeerId;
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, intro_queue_key::intro_queue_key,
};
use pigeon_net::mailbox_v1::{MailboxV1ClientCodec, WireRequest};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, ConfirmIntro, ErrorCode, IntroBlobNames, IntroQueueKey, IntroTicket,
        PutIntro, ReadIntro, Request, ReserveIntro, Response,
        limits::{MAX_BLOB_BYTES, MIN_INTRO_BLOB_BYTES},
        notify::NotifyKind,
    },
};

use pigeon_sdk::{
    error::{IntroSendError, TransportError},
    port::{IntroNode, IntroSigner, NoticeEvent, NotifyError, OwnIntroQueue, SendPermit},
};

use super::{ClassN, Libp2pNode, Subject, held::Exchange, nonce_of, unexpected};
use crate::notify::intro_subscribe;

/// Refuses a blob of a size no node stores in an intro queue, before a ticket
/// is taken. The node holds the same floor and checks the size before it
/// redeems the ticket (`IntroService::put`), so a refused blob costs no ticket
/// on either side.
fn check_blob_size(blob_len: usize) -> Result<(), IntroSendError> {
    if (MIN_INTRO_BLOB_BYTES..=MAX_BLOB_BYTES).contains(&blob_len) {
        Ok(())
    } else {
        Err(IntroSendError::BlobSizeRefused)
    }
}

/// The request for a ticket for the queue of `device`.
fn reserve_request(device: &RemoteDevice) -> Request {
    Request::ReserveIntro(ReserveIntro {
        account_id: *device.account_id().as_bytes(),
        device_id: device.device_id().get(),
    })
}

/// The request that puts `blob` in the queue of `device`, spending `ticket`.
fn put_request(device: &RemoteDevice, ticket: IntroTicket, blob: Vec<u8>) -> Request {
    Request::PutIntro(PutIntro {
        account_id: *device.account_id().as_bytes(),
        device_id: device.device_id().get(),
        ticket,
        blob,
    })
}

/// The public name of the own queue at the node.
fn queue_of(own: &OwnIntroQueue) -> IntroQueueKey {
    intro_queue_key(own.account_id().as_bytes(), own.device_id().get())
}

/// The challenge for the "intro read" nonce of the own queue.
fn read_challenge_request(own: &OwnIntroQueue) -> ChallengeRequest {
    ChallengeRequest::IntroRead(queue_of(own))
}

/// The request that reads the own queue: the proof of the device key over
/// `node_peer_id`, the own account and device id, and `nonce`.
///
/// # Errors
/// [`TransportError::Proof`] when the proof cannot be built, for example for an
/// empty or over-long peer id.
fn read_request(
    own: &OwnIntroQueue,
    signer: IntroSigner<'_>,
    node_peer_id: &[u8],
    nonce: ChallengeNonce,
) -> Result<Request, TransportError> {
    let proof = signer
        .sign_intro_read(node_peer_id, &nonce)
        .map_err(TransportError::Proof)?;
    Ok(Request::ReadIntro(ReadIntro {
        account_id: *own.account_id().as_bytes(),
        device_id: own.device_id().get(),
        auth_proof: *proof.as_bytes(),
        challenge_nonce: nonce,
    }))
}

/// The request that confirms `names` of the own queue: the proof of the device
/// key over `node_peer_id`, the own account and device id, `nonce` and `names`,
/// built by `pigeon-crypto` (ADR 0021 section 2.7).
///
/// # Errors
/// [`TransportError::Proof`] when the proof cannot be built, for example for an
/// empty or over-long peer id.
fn confirm_request(
    own: &OwnIntroQueue,
    signer: IntroSigner<'_>,
    node_peer_id: &[u8],
    nonce: ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<Request, TransportError> {
    let proof = signer
        .sign_intro_confirm(node_peer_id, &nonce, names)
        .map_err(TransportError::Proof)?;
    Ok(Request::ConfirmIntro(ConfirmIntro {
        account_id: *own.account_id().as_bytes(),
        device_id: own.device_id().get(),
        names: names.clone(),
        auth_proof: *proof.as_bytes(),
        challenge_nonce: nonce,
    }))
}

/// The ticket of the answer to a reservation. The node gives `DENIED` for
/// every refusal, and that is the one [`IntroSendError::TicketRefused`]; any
/// other answer is not a refusal this request has, so it is a transport error.
fn ticket_of(response: Response) -> Result<IntroTicket, IntroSendError> {
    match response {
        Response::ReserveIntro { ticket } => Ok(ticket),
        Response::Error(ErrorCode::Denied) => Err(IntroSendError::TicketRefused),
        other => Err(IntroSendError::Transport(unexpected(&other))),
    }
}

/// The outcome of the answer to a put: stored, refused (`DENIED`, `INVALID`),
/// or no room (`QUOTA_EXCEEDED`).
fn put_outcome(response: Response) -> Result<(), IntroSendError> {
    match response {
        Response::PutIntro => Ok(()),
        Response::Error(ErrorCode::Denied | ErrorCode::Invalid) => Err(IntroSendError::PutRefused),
        Response::Error(ErrorCode::QuotaExceeded) => Err(IntroSendError::QueueFull),
        other => Err(IntroSendError::Transport(unexpected(&other))),
    }
}

/// The blobs of the answer to a read. A refusal, `DENIED` included, is the
/// error of [`unexpected`], never an empty list. The names are dropped on
/// purpose: the caller names each blob from its bytes and trusts no name it
/// was told (ADR 0025 section 2.8.3).
fn blobs_of(response: Response) -> Result<Vec<Vec<u8>>, TransportError> {
    match response {
        Response::ReadIntro { blobs, names: _ } => Ok(blobs),
        other => Err(unexpected(&other)),
    }
}

/// The read of the own queue: a challenge, and a `ReadIntro` with the proof of the device key.
struct QueueRead<'a> {
    own: &'a OwnIntroQueue,
    signer: IntroSigner<'a>,
}

impl Exchange<MailboxV1ClientCodec> for QueueRead<'_> {
    type Number = ChallengeNonce;
    type Answer = Vec<Vec<u8>>;
    type Error = TransportError;

    fn number_request(&self) -> WireRequest {
        Request::Challenge(read_challenge_request(self.own)).into()
    }

    fn number_of(response: Response) -> Result<ChallengeNonce, TransportError> {
        nonce_of(response)
    }

    fn signed(self, node: &PeerId, nonce: ChallengeNonce) -> Result<WireRequest, TransportError> {
        Ok(read_request(self.own, self.signer, &node.to_bytes(), nonce)?.into())
    }

    fn answer_of(response: Response) -> Result<Vec<Vec<u8>>, TransportError> {
        blobs_of(response)
    }
}

/// The delivery of `blob` into the queue of `device`: a ticket, and a `PutIntro` that spends it.
struct Delivery<'a> {
    device: &'a RemoteDevice,
    blob: Vec<u8>,
}

impl Exchange<MailboxV1ClientCodec> for Delivery<'_> {
    type Number = IntroTicket;
    type Answer = ();
    type Error = IntroSendError;

    fn number_request(&self) -> WireRequest {
        reserve_request(self.device).into()
    }

    fn number_of(response: Response) -> Result<IntroTicket, IntroSendError> {
        ticket_of(response)
    }

    fn signed(self, _node: &PeerId, ticket: IntroTicket) -> Result<WireRequest, TransportError> {
        Ok(put_request(self.device, ticket, self.blob).into())
    }

    fn answer_of(response: Response) -> Result<(), IntroSendError> {
        put_outcome(response)
    }
}

/// The confirm of `names` of the own queue. The nonce of the read is spent, so it redeems one of
/// its own.
struct QueueConfirm<'a> {
    own: &'a OwnIntroQueue,
    names: &'a IntroBlobNames,
    signer: IntroSigner<'a>,
}

impl Exchange<MailboxV1ClientCodec> for QueueConfirm<'_> {
    type Number = ChallengeNonce;
    type Answer = ();
    type Error = TransportError;

    fn number_request(&self) -> WireRequest {
        Request::Challenge(read_challenge_request(self.own)).into()
    }

    fn number_of(response: Response) -> Result<ChallengeNonce, TransportError> {
        nonce_of(response)
    }

    fn signed(self, node: &PeerId, nonce: ChallengeNonce) -> Result<WireRequest, TransportError> {
        let node = node.to_bytes();
        Ok(confirm_request(self.own, self.signer, &node, nonce, self.names)?.into())
    }

    fn answer_of(response: Response) -> Result<(), TransportError> {
        match response {
            Response::ConfirmIntro => Ok(()),
            other => Err(unexpected(&other)),
        }
    }
}

impl Libp2pNode<ClassN> {
    /// Asks for a ticket for the queue of `device`. Private: a ticket is spent
    /// by [`Self::put_intro_blob`] on this connection and by nothing else.
    async fn take_intro_ticket(
        &mut self,
        device: &RemoteDevice,
    ) -> Result<IntroTicket, IntroSendError> {
        let response = self
            .connection
            .request(reserve_request(device).into())
            .await?;
        ticket_of(response)
    }

    /// Puts `blob` in the queue of `device` with `ticket`. Private, see
    /// [`Self::take_intro_ticket`].
    async fn put_intro_blob(
        &mut self,
        device: &RemoteDevice,
        ticket: IntroTicket,
        blob: Vec<u8>,
    ) -> Result<(), IntroSendError> {
        let response = self
            .connection
            .request(put_request(device, ticket, blob).into())
            .await?;
        put_outcome(response)
    }
}

impl IntroNode for Libp2pNode<ClassN> {
    fn is_spent(&self) -> bool {
        self.connection.is_spent()
    }

    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        check_blob_size(blob.len())?;
        // A local of this call: one ticket, one put, one connection.
        let ticket = self.take_intro_ticket(device).await?;
        self.put_intro_blob(device, ticket, blob).await
    }

    async fn send_intro_on(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        check_blob_size(blob.len())?;
        let subject = Subject::Delivery(Box::new(*device), blob.clone());
        let delivery = Delivery { device, blob };
        self.beside
            .go_on(&mut self.connection, subject, delivery)
            .await
    }

    async fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.read.clear();
        self.read_own_intro_on(own, signer).await
    }

    async fn read_own_intro_on(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let subject = Subject::Queue(queue_of(own));
        let read = QueueRead { own, signer };
        self.read.go_on(&mut self.connection, subject, read).await
    }

    async fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> Result<(), TransportError> {
        let subject = Subject::Confirm(queue_of(own), names.clone());
        let confirm = QueueConfirm { own, names, signer };
        self.beside
            .go_on(&mut self.connection, subject, confirm)
            .await
    }

    async fn subscribe_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> Result<(), NotifyError> {
        self.connection
            .subscribe(NotifyKind::Intro, |nonce, node_peer_id| {
                intro_subscribe(own, signer, nonce, node_peer_id)
            })
            .await
    }

    async fn next_intro_notice(&mut self) -> NoticeEvent {
        self.connection.next_notice().await
    }
}

#[cfg(test)]
mod tests {
    use pigeon_core::padding::BUCKET_BYTES;
    use pigeon_crypto::{
        account::AccountId,
        device::DeviceId,
        identity_records::device_list::{DeviceSet, VerifiedDeviceList},
        intro_read_proof::IntroReadProof,
        mothers,
    };
    use pigeon_proto::mailbox_v1::IntroBlobName;

    use super::*;
    use crate::libp2p_node::test_scene::{SEED, Scene};

    const NODE_PEER_ID: &[u8] = b"the peer id the handshake proved";
    const NONCE: [u8; 32] = [7; 32];

    fn device_id(value: u8) -> DeviceId {
        DeviceId::new(value).unwrap()
    }

    /// An account that lists two devices, the way a contact's verified list does.
    struct Contact {
        account_id: AccountId,
        list: VerifiedDeviceList,
    }

    fn contact() -> Contact {
        let account = mothers::Account::of(SEED);
        let mut devices = DeviceSet::new();
        devices
            .add(device_id(1), mothers::device_auth_public_key())
            .unwrap();
        devices
            .add(device_id(2), mothers::device_auth_public_key())
            .unwrap();
        let bytes = account.device_list(2, &devices);
        let list = VerifiedDeviceList::verify(&bytes, account.keys(), None).unwrap();
        Contact {
            account_id: *account.keys().account_id(),
            list,
        }
    }

    fn remote(contact: &Contact, id: u8) -> RemoteDevice {
        contact.list.active_device(device_id(id)).unwrap()
    }

    #[test]
    fn a_reservation_names_the_account_and_device_of_the_remote_device() {
        let contact = contact();

        let request = reserve_request(&remote(&contact, 2));

        assert_eq!(
            request.encode().unwrap(),
            Request::ReserveIntro(ReserveIntro {
                account_id: *contact.account_id.as_bytes(),
                device_id: 2,
            })
            .encode()
            .unwrap()
        );
    }

    #[test]
    fn a_put_names_the_device_of_the_remote_device_and_carries_the_ticket_and_blob() {
        let contact = contact();
        let ticket = IntroTicket::new([9; 32]);

        let request = put_request(&remote(&contact, 2), ticket, vec![1, 2, 3]);

        assert_eq!(
            request.encode().unwrap(),
            Request::PutIntro(PutIntro {
                account_id: *contact.account_id.as_bytes(),
                device_id: 2,
                ticket,
                blob: vec![1, 2, 3],
            })
            .encode()
            .unwrap()
        );
    }

    #[test]
    fn a_read_challenge_is_for_the_queue_key_of_the_own_account_and_device() {
        let scene = Scene::new();
        let own = OwnIntroQueue::of(&scene.profile);

        let request = read_challenge_request(&own);

        let expected = intro_queue_key(scene.account_id().as_bytes(), scene.own_id().get());
        assert_eq!(request, ChallengeRequest::IntroRead(expected));
        assert_ne!(
            expected,
            intro_queue_key(scene.account_id().as_bytes(), scene.own_id().get() + 1),
            "the queue of another device is another queue"
        );
    }

    #[test]
    fn a_read_names_the_own_device_and_its_proof_verifies_for_that_device_only() {
        let scene = Scene::new();
        let own = OwnIntroQueue::of(&scene.profile);
        let signer = scene.profile.intro_signer_for_test().unwrap();
        let nonce = ChallengeNonce::new(NONCE);

        let request = read_request(&own, signer, NODE_PEER_ID, nonce).unwrap();

        let Request::ReadIntro(read) = request else {
            panic!("a read request was expected");
        };
        let (account, id) = (scene.account_id(), scene.own_id());
        assert_eq!(read.account_id, *account.as_bytes());
        assert_eq!(read.device_id, id.get());
        assert_eq!(read.challenge_nonce, nonce);
        let proof = IntroReadProof::from_bytes(&read.auth_proof).unwrap();
        let key = scene.own_key();
        assert_eq!(
            proof.verify(&key, NODE_PEER_ID, &account, id, &nonce),
            Ok(())
        );
        assert!(
            proof
                .verify(
                    &key,
                    NODE_PEER_ID,
                    &account,
                    device_id(id.get() + 1),
                    &nonce
                )
                .is_err(),
            "the proof is for the own device only"
        );
        assert!(
            proof
                .verify(&key, b"another node", &account, id, &nonce)
                .is_err(),
            "the proof is for the node it was signed for only"
        );
    }

    #[test]
    fn a_read_is_signed_by_the_key_of_the_profile_and_not_by_another_key() {
        let scene = Scene::new();
        let own = OwnIntroQueue::of(&scene.profile);
        let signer = scene.profile.intro_signer_for_test().unwrap();
        let nonce = ChallengeNonce::new(NONCE);

        let Ok(Request::ReadIntro(read)) = read_request(&own, signer, NODE_PEER_ID, nonce) else {
            panic!("a read request was expected");
        };

        let proof = IntroReadProof::from_bytes(&read.auth_proof).unwrap();
        assert!(
            proof
                .verify(
                    &mothers::device_auth_public_key(),
                    NODE_PEER_ID,
                    &scene.account_id(),
                    scene.own_id(),
                    &nonce
                )
                .is_err()
        );
    }

    #[test]
    fn a_read_with_an_empty_node_peer_id_builds_no_proof() {
        let scene = Scene::new();
        let own = OwnIntroQueue::of(&scene.profile);
        let signer = scene.profile.intro_signer_for_test().unwrap();

        let result = read_request(&own, signer, &[], ChallengeNonce::new(NONCE));

        assert!(matches!(result, Err(TransportError::Proof(_))));
    }

    #[test]
    fn a_blob_of_exactly_the_smallest_bucket_is_refused_and_one_byte_more_is_not() {
        assert_eq!(
            check_blob_size(BUCKET_BYTES[0]),
            Err(IntroSendError::BlobSizeRefused)
        );
        assert_eq!(check_blob_size(BUCKET_BYTES[0] + 1), Ok(()));
    }

    #[test]
    fn a_blob_of_the_largest_size_is_taken_and_one_byte_more_is_refused() {
        assert_eq!(check_blob_size(MAX_BLOB_BYTES), Ok(()));
        assert_eq!(
            check_blob_size(MAX_BLOB_BYTES + 1),
            Err(IntroSendError::BlobSizeRefused)
        );
    }

    #[test]
    fn an_empty_blob_is_refused_locally() {
        assert_eq!(check_blob_size(0), Err(IntroSendError::BlobSizeRefused));
    }

    #[test]
    fn a_denied_reservation_is_the_one_ticket_refusal() {
        assert_eq!(
            ticket_of(Response::Error(ErrorCode::Denied)),
            Err(IntroSendError::TicketRefused)
        );
    }

    #[test]
    fn a_reservation_answer_that_is_no_denial_is_a_transport_error_and_not_a_ticket_refusal() {
        for code in [ErrorCode::QuotaExceeded, ErrorCode::Invalid] {
            assert_eq!(
                ticket_of(Response::Error(code)),
                Err(IntroSendError::Transport(TransportError::Rejected(code)))
            );
        }
        assert_eq!(
            ticket_of(Response::Put),
            Err(IntroSendError::Transport(
                TransportError::UnexpectedResponse
            ))
        );
    }

    #[test]
    fn a_stored_put_is_ok() {
        assert_eq!(put_outcome(Response::PutIntro), Ok(()));
    }

    #[test]
    fn a_denied_or_invalid_put_is_a_put_refusal() {
        for code in [ErrorCode::Denied, ErrorCode::Invalid] {
            assert_eq!(
                put_outcome(Response::Error(code)),
                Err(IntroSendError::PutRefused)
            );
        }
    }

    #[test]
    fn a_put_over_the_quota_is_a_full_queue_and_not_a_put_refusal() {
        assert_eq!(
            put_outcome(Response::Error(ErrorCode::QuotaExceeded)),
            Err(IntroSendError::QueueFull)
        );
    }

    #[test]
    fn a_put_answer_of_another_kind_is_a_transport_error() {
        assert_eq!(
            put_outcome(Response::Error(ErrorCode::Internal)),
            Err(IntroSendError::Transport(TransportError::Rejected(
                ErrorCode::Internal
            )))
        );
    }

    #[test]
    fn the_names_the_node_sent_with_the_blobs_are_dropped() {
        let response = Response::ReadIntro {
            blobs: vec![vec![1], vec![2]],
            names: vec![IntroBlobName::new([5; 32]), IntroBlobName::new([6; 32])],
        };

        assert_eq!(blobs_of(response), Ok(vec![vec![1], vec![2]]));
    }

    #[test]
    fn a_denied_read_is_an_error_and_never_an_empty_answer() {
        assert_eq!(
            blobs_of(Response::Error(ErrorCode::Denied)),
            Err(TransportError::Rejected(ErrorCode::Denied))
        );
    }
}
