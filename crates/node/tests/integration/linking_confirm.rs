// SPDX-License-Identifier: AGPL-3.0-only
//! The names of a `ReadIntro` answer and the `ConfirmLinkingIntro` of a
//! temporary queue (ADR 0025 sections 2.6.8 and 2.8.3, card PS-827), through
//! the node's request handler with the production adapters and real
//! signatures.
//!
//! The queue is opened with the witness of a real signed bundle (PS-615,
//! ADR 0025 section 2.6.2), so it is bound to the temporary device key of that
//! bundle. Every refusal is the same `DENIED`, and a refused confirm deletes
//! nothing: the blobs are still served by an honest read afterwards.
//!
//! The work of a refused confirm is counted with `pigeon_crypto::work_count`
//! (feature `test-support`), as for `ReadIntro` in `constant_work`: a queue
//! with no binding (never opened, or a device's own queue) costs the one
//! signature check of a bound queue with a bad proof (SL-PS584 F3).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use crate::linking_witness;

use common::{
    intro_node::{INTRO_BLOB_BYTES, IntroNode, denied, put_request, read_request, reserve_request},
    linking::{self as invitations, Invitation, LIFETIME_MS},
    records::{Account, Device},
};
use libp2p::PeerId;
use linking_witness::Temporary;
use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    intro_queue_key::intro_queue_key,
    mailbox_write_proof::BlobDigest,
    work_count::{self, WorkCounts},
};
use pigeon_node::intro::ConfirmOutcome;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, ConfirmLinkingIntro, IntroBlobName, IntroBlobNames, IntroQueueKey,
        IntroTicket, PutIntro, ReadIntro, Request, ReserveIntro, Response,
        limits::ACCOUNT_ID_BYTES, linking_confirm_signed_bytes,
    },
};

/// The device id of every temporary queue (ADR 0025 section 2.1).
const DEVICE_ID: u8 = 1;

/// The work of a refused confirm: one signature check and the hash of the
/// queue key, 58 = 25 (prefix `pigeon.intro-queue-key.v1`) + 32 (account id) +
/// 1 (device id), ADR 0001 prefix table. No canonical key check and no blob
/// hashed: a refused confirm reads no blob.
const REFUSED_CONFIRM_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 0,
    hashed_bytes: 58,
};

fn ticket_of(response: Response) -> IntroTicket {
    match response {
        Response::ReserveIntro { ticket } => ticket,
        other => panic!("no ticket: {other:?}"),
    }
}

fn nonce_of(response: Response) -> ChallengeNonce {
    match response {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    }
}

fn queue_of(account_id: &[u8; ACCOUNT_ID_BYTES]) -> IntroQueueKey {
    intro_queue_key(account_id, DEVICE_ID)
}

/// A stranger writes one blob of `fill` into the temporary queue of
/// `account_id`.
fn receive(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES], fill: u8) {
    let stranger = PeerId::random();
    let ticket = ticket_of(node.handle(
        &stranger,
        &Request::ReserveIntro(ReserveIntro {
            account_id: *account_id,
            device_id: DEVICE_ID,
        }),
    ));
    let put = Request::PutIntro(PutIntro {
        account_id: *account_id,
        device_id: DEVICE_ID,
        ticket,
        blob: vec![fill; INTRO_BLOB_BYTES],
    });
    assert_eq!(node.handle(&stranger, &put), Response::PutIntro);
}

/// An intro read challenge for the queue `queue`, issued to `reader`.
fn read_challenge(node: &IntroNode, reader: &PeerId, queue: IntroQueueKey) -> ChallengeNonce {
    nonce_of(node.handle(
        reader,
        &Request::Challenge(ChallengeRequest::IntroRead(queue)),
    ))
}

/// The honest read of a temporary account's own queue.
fn read_honest(node: &IntroNode, temporary: &Temporary) -> Response {
    let reader = PeerId::random();
    let nonce = read_challenge(node, &reader, queue_of(&temporary.id()));
    let request = Request::ReadIntro(ReadIntro {
        account_id: temporary.id(),
        device_id: DEVICE_ID,
        auth_proof: temporary.read_proof(&node.peer, &nonce),
        challenge_nonce: nonce,
    });
    node.handle(&reader, &request)
}

fn blobs_and_names(response: Response) -> (Vec<Vec<u8>>, Vec<IntroBlobName>) {
    match response {
        Response::ReadIntro { blobs, names } => (blobs, names),
        other => panic!("not a read: {other:?}"),
    }
}

/// The names of `names` in the strict order a confirm carries them.
fn sorted(mut names: Vec<IntroBlobName>) -> IntroBlobNames {
    names.sort();
    names.dedup();
    IntroBlobNames::new(names).unwrap()
}

/// A confirm of `names` in the queue of `account_id`, signed by `key` over the
/// statement for this node, the queue and `nonce`.
fn confirm_signed_by(
    node: &IntroNode,
    key: &DeviceAuthKey,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    names: &IntroBlobNames,
    nonce: ChallengeNonce,
) -> ConfirmLinkingIntro {
    let statement =
        linking_confirm_signed_bytes(&node.peer.to_bytes(), &queue_of(account_id), &nonce, names)
            .unwrap();
    ConfirmLinkingIntro {
        account_id: *account_id,
        names: names.clone(),
        auth_proof: *key.sign(&statement).unwrap().as_bytes(),
        challenge_nonce: nonce,
    }
}

/// A temporary queue opened by its witness, holding the blobs `fills`.
fn opened_with(node: &IntroNode, fills: &[u8]) -> Temporary {
    let temporary = Temporary::new();
    node.intro.open_linking_queue(&temporary.witness);
    for fill in fills {
        receive(node, &temporary.id(), *fill);
    }
    temporary
}

#[test]
fn a_read_answer_names_each_blob_by_the_sha256_of_its_bytes() {
    let node = IntroNode::new(&[]);
    let temporary = opened_with(&node, &[0x11, 0x22]);
    let (blobs, names) = blobs_and_names(read_honest(&node, &temporary));
    assert_eq!(blobs.len(), 2);
    assert_eq!(names.len(), 2);
    for (blob, name) in blobs.iter().zip(&names) {
        assert_eq!(name.as_bytes(), BlobDigest::of(blob).as_bytes());
    }
    assert_ne!(names[0], names[1]);
}

#[test]
fn the_names_are_the_same_on_every_read() {
    let node = IntroNode::new(&[]);
    let temporary = opened_with(&node, &[0x11, 0x22]);
    let first = blobs_and_names(read_honest(&node, &temporary)).1;
    let second = blobs_and_names(read_honest(&node, &temporary)).1;
    assert_eq!(first, second);
}

#[test]
fn a_confirm_signed_by_another_key_is_denied_and_deletes_nothing() {
    let node = IntroNode::new(&[]);
    let temporary = opened_with(&node, &[0x11, 0x22]);
    let names = sorted(blobs_and_names(read_honest(&node, &temporary)).1);
    let reader = PeerId::random();
    let nonce = read_challenge(&node, &reader, queue_of(&temporary.id()));
    let stranger = DeviceAuthKey::generate_for_tests().unwrap();
    let confirm = confirm_signed_by(&node, &stranger, &temporary.id(), &names, nonce);
    assert_eq!(
        node.handle(&reader, &Request::ConfirmLinkingIntro(confirm)),
        denied()
    );
    assert_eq!(blobs_and_names(read_honest(&node, &temporary)).0.len(), 2);
}

#[test]
fn a_confirm_of_a_queue_that_was_never_opened_is_denied() {
    let node = IntroNode::new(&[]);
    let unopened = Temporary::new();
    let reader = PeerId::random();
    let nonce = read_challenge(&node, &reader, queue_of(&unopened.id()));
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let names = sorted(vec![IntroBlobName::new([1; 32])]);
    let confirm = confirm_signed_by(&node, &key, &unopened.id(), &names, nonce);
    assert_eq!(
        node.handle(&reader, &Request::ConfirmLinkingIntro(confirm)),
        denied()
    );
}

/// A device's own intro queue has a custodian key but no linking binding, so
/// even a proof by that very key is refused: the confirm deletes only from a
/// temporary queue. Planted-bug control: let the confirm take its owner from
/// `queue_owner` (linking binding or custodian key) and this confirm passes.
#[test]
fn a_confirm_of_a_device_queue_is_denied_even_with_its_custodian_key() {
    let node = IntroNode::new(&[]);
    let (alice, device) = (Account::alice(), Device::new(DEVICE_ID));
    node.make_custodian(&alice, &device);
    let stranger = PeerId::random();
    let ticket = ticket_of(node.handle(&stranger, &reserve_request(&alice, DEVICE_ID)));
    assert_eq!(
        node.handle(&stranger, &put_request(&alice, DEVICE_ID, ticket, 0x33)),
        Response::PutIntro
    );
    let read = |node: &IntroNode| {
        let reader = PeerId::random();
        let nonce = read_challenge(node, &reader, queue_of(&alice.id()));
        let proof = alice.intro_read_proof(&device, DEVICE_ID, &node.peer, &nonce);
        node.handle(&reader, &read_request(&alice, DEVICE_ID, proof, nonce))
    };
    let names = sorted(blobs_and_names(read(&node)).1);
    let reader = PeerId::random();
    let nonce = read_challenge(&node, &reader, queue_of(&alice.id()));
    let statement = linking_confirm_signed_bytes(
        &node.peer.to_bytes(),
        &queue_of(&alice.id()),
        &nonce,
        &names,
    )
    .unwrap();
    let confirm = ConfirmLinkingIntro {
        account_id: alice.id(),
        names,
        auth_proof: device.sign(&statement),
        challenge_nonce: nonce,
    };
    assert_eq!(
        node.handle(&reader, &Request::ConfirmLinkingIntro(confirm)),
        denied()
    );
    assert_eq!(blobs_and_names(read(&node)).0.len(), 1);
}

/// Runs `work` and returns its result with the operations it did on this
/// thread. Earlier work (fixtures sign and verify too) is dropped first.
fn counted<T>(work: impl FnOnce() -> T) -> (T, WorkCounts) {
    work_count::reset();
    let result = work();
    (result, work_count::take())
}

/// A confirm of `account_id`'s queue with a stranger's proof, on a fresh
/// challenge issued before the counting starts.
fn refused_confirm(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES]) -> WorkCounts {
    let reader = PeerId::random();
    let nonce = read_challenge(node, &reader, queue_of(account_id));
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let names = sorted(vec![IntroBlobName::new([7; 32])]);
    let confirm = confirm_signed_by(node, &key, account_id, &names, nonce);
    let (outcome, work) = counted(|| node.intro.confirm_linking(&confirm, &reader).unwrap());
    assert_eq!(outcome, ConfirmOutcome::Denied);
    work
}

/// An invitation published through the real `PublishLinkingBundle`, holding
/// one delivered blob.
fn published_with_a_blob(node: &IntroNode) -> Invitation {
    let invitation = Invitation::now(node);
    assert_eq!(
        invitations::publish(node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(
        invitations::deliver_blob(node, &invitation.temporary_id()),
        Response::PutIntro
    );
    invitation
}

/// SL-PS584 F3: a confirm of a queue with no binding is verified against the
/// stand-in key, so it does exactly the work of a bound queue with a bad
/// proof, whether the queue was never opened, was closed by `CloseLinking`,
/// or ended with its grace. Planted-bug control: let `confirm_linking` skip
/// the stand-in verify when there is no owner, and the unbound counts drop to
/// no signature check.
#[test]
fn a_refused_confirm_does_the_same_work_whether_the_queue_is_bound_or_not() {
    let node = IntroNode::new(&[]);
    let bound = opened_with(&node, &[0x11]);
    let unopened = Temporary::new();
    let bound_work = refused_confirm(&node, &bound.id());
    assert_eq!(
        bound_work, REFUSED_CONFIRM_WORK,
        "confirm: bad proof, bound queue (reference)"
    );
    assert_eq!(
        refused_confirm(&node, &unopened.id()),
        bound_work,
        "confirm: queue never opened"
    );
    // An account with no binding at all, as a device's own queue has none.
    assert_eq!(
        refused_confirm(&node, &[0x5C; ACCOUNT_ID_BYTES]),
        bound_work,
        "confirm: not a temporary queue"
    );
    // Closed by the honest `CloseLinking` of the temporary device key.
    let closed = published_with_a_blob(&node);
    assert_eq!(invitations::close(&node, &closed), Response::CloseLinking);
    assert_eq!(
        refused_confirm(&node, &closed.temporary_id()),
        bound_work,
        "confirm: queue closed"
    );
    // Ended with its grace. `confirm_linking` is counted without the
    // handler, so the linking expiry runs first through one handler request
    // (the read, which is refused because the queue is gone).
    let expired = published_with_a_blob(&node);
    invitations::advance_ms(&node, LIFETIME_MS);
    assert_eq!(invitations::read(&node, &expired), denied());
    assert_eq!(
        refused_confirm(&node, &expired.temporary_id()),
        bound_work,
        "confirm: queue expired"
    );
}
