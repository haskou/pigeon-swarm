// SPDX-License-Identifier: AGPL-3.0-only
//! The intro requests of `/pigeon/mailbox/1` on a class N connection that serve
//! messages (ADR 0021 section 2.7): leave a blob in the intro queue of a
//! contact's device, and read the intro queue of the own device. The temporary
//! queue of a device that is being linked has its own calls in `linking`.
//!
//! **What this module guarantees, in the order a reviewer would try to break
//! it:**
//!
//! - The account and the device id of a request come from a [`RemoteDevice`]
//!   (the active holder of an id in a verified `DeviceList`) when sending and
//!   from an [`OwnIntroQueue`] (the profile's own account, device id and key)
//!   when reading. Only the request builders below read them, so a request
//!   cannot name any other device.
//! - One ticket serves one blob. The ticket is a local of [`send_intro`]: it is
//!   taken and spent on the same connection, never returned, stored or retried,
//!   and the two steps are private so no caller can split them.
//! - A blob that no node would store is refused before the ticket is taken,
//!   because tickets are scarce (ADR 0021 section 2.7, step 2).
//! - Every refusal is mapped to the variant a sender needs and the node's
//!   answer is dropped; nothing here keeps the blob, the ticket or a proof in
//!   an error.
//! - A read is proved over the peer id the handshake proved, answers go only
//!   through the capped codec of `pigeon_net::mailbox_v1`, and the names the
//!   node sends are dropped. A refusal is an error, never an empty answer.
//!
//! [`send_intro`]: crate::port::IntroNode::send_intro

use pigeon_core::padding::BUCKET_BYTES;
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, intro_confirm_proof::IntroConfirmProof,
    intro_queue_key::intro_queue_key, intro_read_proof::IntroReadProof,
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, ConfirmIntro, ErrorCode, IntroBlobNames, IntroTicket, PutIntro,
        ReadIntro, Request, ReserveIntro, Response, limits::MAX_BLOB_BYTES,
    },
};

use super::{ClassN, Libp2pNode, unexpected};
use crate::{
    error::{IntroSendError, TransportError},
    port::{IntroNode, OwnIntroQueue, SendPermit},
};

/// The smallest blob a node stores in an intro queue: one byte more than the
/// smallest bucket (ADR 0021 section 2.7, `PutIntro` step 2). The node refuses
/// a shorter one only after the ticket is spent, so this side refuses it first.
///
/// Until the outer pad makes every blob exactly one bucket, the stored blob is
/// a little shorter than its bucket, so a floor at a larger bucket would
/// refuse every real first message. The node holds the same rule; the test
/// `an_intro_blob_of_exactly_4_kib_is_refused_before_a_ticket_is_taken` pins
/// the two together, since the sdk cannot depend on the node.
const MIN_INTRO_BLOB_BYTES: usize = BUCKET_BYTES[0] + 1;

/// Refuses a blob of a size no node stores in an intro queue, before a ticket
/// is spent on it.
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

/// The request for the "intro read" nonce of the own queue.
fn read_challenge_request(own: &OwnIntroQueue<'_>) -> Request {
    let queue = intro_queue_key(own.account_id().as_bytes(), own.device_id().get());
    Request::Challenge(ChallengeRequest::IntroRead(queue))
}

/// The request that reads the own queue: the proof of the device key over
/// `node_peer_id`, the own account and device id, and `nonce`.
///
/// # Errors
/// [`TransportError::Proof`] when the proof cannot be built, for example for an
/// empty or over-long peer id.
fn read_request(
    own: &OwnIntroQueue<'_>,
    node_peer_id: &[u8],
    nonce: ChallengeNonce,
) -> Result<Request, TransportError> {
    let proof = IntroReadProof::sign(
        own.auth_key(),
        node_peer_id,
        own.account_id(),
        own.device_id(),
        &nonce,
    )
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
    own: &OwnIntroQueue<'_>,
    node_peer_id: &[u8],
    nonce: ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<Request, TransportError> {
    let proof = IntroConfirmProof::sign(
        own.auth_key(),
        node_peer_id,
        own.account_id(),
        own.device_id(),
        &nonce,
        names,
    )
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

    /// The one-time nonce for a read of the own queue.
    async fn own_intro_nonce(
        &mut self,
        own: &OwnIntroQueue<'_>,
    ) -> Result<ChallengeNonce, TransportError> {
        match self
            .connection
            .request(read_challenge_request(own).into())
            .await?
        {
            Response::Challenge { nonce } => Ok(nonce),
            other => Err(unexpected(&other)),
        }
    }
}

impl IntroNode for Libp2pNode<ClassN> {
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

    async fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        _permit: SendPermit<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let nonce = self.own_intro_nonce(own).await?;
        // The peer id is the one the handshake of this connection proved.
        let request = read_request(own, &Self::node_peer_id(self), nonce)?;
        let response = self.connection.request(request.into()).await?;
        blobs_of(response)
    }

    async fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        names: &IntroBlobNames,
        _permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        // The nonce of the read is spent: the confirm redeems one of its own.
        let nonce = self.own_intro_nonce(own).await?;
        let request = confirm_request(own, &Self::node_peer_id(self), nonce, names)?;
        match self.connection.request(request.into()).await? {
            Response::ConfirmIntro => Ok(()),
            other => Err(unexpected(&other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_core::account::Account;
    use pigeon_crypto::{
        account::AccountId,
        device::DeviceId,
        device_auth::DeviceAuthKey,
        identity_records::{
            RecordSigner,
            device_list::{DeviceSet, VerifiedDeviceList},
        },
        registration_id::RegistrationId,
    };
    use pigeon_proto::mailbox_v1::IntroBlobName;

    use super::*;

    const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const NODE_PEER_ID: &[u8] = b"the peer id the handshake proved";
    const NONCE: [u8; 32] = [7; 32];

    fn device_id(value: u8) -> DeviceId {
        DeviceId::new(value).unwrap()
    }

    /// An account that lists two devices, the way a contact's verified list does.
    struct Contact {
        account_id: AccountId,
        first_key: DeviceAuthKey,
        second_key: DeviceAuthKey,
        list: VerifiedDeviceList,
    }

    fn contact() -> Contact {
        let account = Account::from_seed_bytes(SEED, RegistrationId::generate()).unwrap();
        let (identity, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let first_key = DeviceAuthKey::generate_for_tests().unwrap();
        let second_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut devices = DeviceSet::new();
        devices
            .add(device_id(1), first_key.public_key().unwrap())
            .unwrap();
        devices
            .add(device_id(2), second_key.public_key().unwrap())
            .unwrap();
        let bytes = crate::test_signing::device_list(&signer, 2, &devices).unwrap();
        let list = VerifiedDeviceList::verify(&bytes, signer.keys(), None).unwrap();
        Contact {
            account_id: account.account_id().unwrap(),
            first_key,
            second_key,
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
            request,
            Request::ReserveIntro(ReserveIntro {
                account_id: *contact.account_id.as_bytes(),
                device_id: 2,
            })
        );
    }

    #[test]
    fn a_put_names_the_device_of_the_remote_device_and_carries_the_ticket_and_blob() {
        let contact = contact();
        let ticket = IntroTicket::new([9; 32]);

        let request = put_request(&remote(&contact, 2), ticket, vec![1, 2, 3]);

        assert_eq!(
            request,
            Request::PutIntro(PutIntro {
                account_id: *contact.account_id.as_bytes(),
                device_id: 2,
                ticket,
                blob: vec![1, 2, 3],
            })
        );
    }

    #[test]
    fn a_read_challenge_is_for_the_queue_key_of_the_own_account_and_device() {
        let contact = contact();
        let own = OwnIntroQueue::for_test(contact.account_id, device_id(2), &contact.second_key);

        let request = read_challenge_request(&own);

        let expected = intro_queue_key(contact.account_id.as_bytes(), 2);
        assert_eq!(
            request,
            Request::Challenge(ChallengeRequest::IntroRead(expected))
        );
        assert_ne!(
            expected,
            intro_queue_key(contact.account_id.as_bytes(), 1),
            "the queue of device 1 is another queue"
        );
    }

    #[test]
    fn a_read_names_the_own_device_and_its_proof_verifies_for_that_device_only() {
        let contact = contact();
        let own = OwnIntroQueue::for_test(contact.account_id, device_id(2), &contact.second_key);
        let nonce = ChallengeNonce::new(NONCE);

        let request = read_request(&own, NODE_PEER_ID, nonce).unwrap();

        let Request::ReadIntro(read) = request else {
            panic!("a read request was expected");
        };
        assert_eq!(read.account_id, *contact.account_id.as_bytes());
        assert_eq!(read.device_id, 2);
        assert_eq!(read.challenge_nonce, nonce);
        let proof = IntroReadProof::from_bytes(&read.auth_proof).unwrap();
        let key = contact.second_key.public_key().unwrap();
        let account = &contact.account_id;
        assert_eq!(
            proof.verify(&key, NODE_PEER_ID, account, device_id(2), &nonce),
            Ok(())
        );
        assert!(
            proof
                .verify(&key, NODE_PEER_ID, account, device_id(1), &nonce)
                .is_err(),
            "the proof is for device 2 only"
        );
        assert!(
            proof
                .verify(&key, b"another node", account, device_id(2), &nonce)
                .is_err(),
            "the proof is for the node it was signed for only"
        );
    }

    #[test]
    fn a_read_is_signed_by_the_key_of_the_queue_and_not_by_another_key_of_the_account() {
        let contact = contact();
        let own = OwnIntroQueue::for_test(contact.account_id, device_id(1), &contact.first_key);
        let nonce = ChallengeNonce::new(NONCE);

        let Ok(Request::ReadIntro(read)) = read_request(&own, NODE_PEER_ID, nonce) else {
            panic!("a read request was expected");
        };

        let proof = IntroReadProof::from_bytes(&read.auth_proof).unwrap();
        let other_key = contact.second_key.public_key().unwrap();
        assert!(
            proof
                .verify(
                    &other_key,
                    NODE_PEER_ID,
                    &contact.account_id,
                    device_id(1),
                    &nonce
                )
                .is_err()
        );
    }

    #[test]
    fn a_read_with_an_empty_node_peer_id_builds_no_proof() {
        let contact = contact();
        let own = OwnIntroQueue::for_test(contact.account_id, device_id(1), &contact.first_key);

        let result = read_request(&own, &[], ChallengeNonce::new(NONCE));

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
