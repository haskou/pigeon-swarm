// SPDX-License-Identifier: AGPL-3.0-only
//! The names of a `ReadIntro` answer and `ConfirmLinkingIntro` of a temporary queue.
//!
//! Sections, in order: `confirm`, `confirm_signed`.

use crate::common;

use common::{
    intro_node::{INTRO_BLOB_BYTES, IntroNode, denied, put_request, read_request, reserve_request},
    linking::{self as invitations, Invitation, LIFETIME_MS, Temporary},
    records::{Account, Device},
};
use libp2p::PeerId;
use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    intro_queue_key::intro_queue_key,
    mailbox_write_proof::BlobDigest,
    work_count::{self, WorkCounts},
};
use pigeon_node::{
    connection_gate::SourcePrefix,
    intro::{ConfirmOutcome, blob_name::intro_blob_name},
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, ConfirmLinkingIntro, IntroBlobName, IntroBlobNames, IntroQueueKey,
        IntroTicket, LINKING_CONFIRM_DOMAIN, PutIntro, ReadIntro, Request, ReserveIntro, Response,
        limits::{ACCOUNT_ID_BYTES, MAX_GET_BLOBS},
        node_bound_confirm_fields,
    },
};

// ----------------------------------------------------------------------
// Section `confirm`
//
// The names of a `ReadIntro` answer and the `ConfirmLinkingIntro` of a
// temporary queue (ADR 0025 sections 2.6.8 and 2.8.3), through
// the node's request handler with the production adapters and real
// signatures.
//
// The queue is opened with the witness of a real signed bundle (ADR 0025
// section 2.6.2), so it is bound to the temporary device key of that bundle.
// Every refusal is the same `DENIED`, and a refused confirm deletes nothing:
// the blobs are still served by an honest read afterwards.
//
// The work of a refused confirm is counted with `pigeon_crypto::work_count`
// (feature `test-support`), as for `ReadIntro` in `constant_work`: a queue
// with no binding (never opened, or a device's own queue) costs the one
// signature check of a bound queue with a bad proof.
// ----------------------------------------------------------------------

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
        node_bound_confirm_fields(&node.peer.to_bytes(), &queue_of(account_id), &nonce, names)
            .unwrap();
    ConfirmLinkingIntro {
        account_id: *account_id,
        names: names.clone(),
        auth_proof: *key
            .sign_for_tests(LINKING_CONFIRM_DOMAIN, &statement)
            .unwrap()
            .as_bytes(),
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
        let nonce = read_challenge(node, &reader, queue_of(&alice.account_id_bytes()));
        let proof = alice.intro_read_proof(&device, DEVICE_ID, &node.peer, &nonce);
        node.handle(&reader, &read_request(&alice, DEVICE_ID, proof, nonce))
    };
    let names = sorted(blobs_and_names(read(&node)).1);
    let reader = PeerId::random();
    let nonce = read_challenge(&node, &reader, queue_of(&alice.account_id_bytes()));
    let statement = node_bound_confirm_fields(
        &node.peer.to_bytes(),
        &queue_of(&alice.account_id_bytes()),
        &nonce,
        &names,
    )
    .unwrap();
    let confirm = ConfirmLinkingIntro {
        account_id: alice.account_id_bytes(),
        names,
        auth_proof: device.sign(LINKING_CONFIRM_DOMAIN, &statement),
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

/// A confirm of a queue with no binding is verified against the stand-in key,
/// so it does exactly the work of a bound queue with a bad proof, whether the
/// queue was never opened, was closed by `CloseLinking`, or ended with its
/// grace. Planted-bug control: let `confirm_linking` skip the stand-in verify
/// when there is no owner, and the unbound counts drop to no signature check.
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

// ----------------------------------------------------------------------
// Section `confirm_signed`
//
// `ConfirmLinkingIntro` with the real signer of the temporary device key,
// `TemporaryIdentity::sign_linking_confirm` (ADR 0025 sections 2.1 and 2.6.8),
// through the node's request handler.
//
// Every invitation is published through the real `PublishLinkingBundle`, so
// its queue is bound to the device key of a verified bundle. Each refusal
// below carries a proof that is valid for something (its own queue, another
// node, other names, another nonce), so the refusal comes from the check the
// test names and not from a bad signature. A refused confirm deletes nothing:
// the blobs are still served by an honest read afterwards.
// ----------------------------------------------------------------------

/// The writers of the three blobs, each from its own source prefix so the
/// share each one holds can be read back.
const WRITERS: [u32; 3] = [81, 82, 83];

/// The size of every blob these tests write, as the ledger counts it.
const BLOB: u64 = INTRO_BLOB_BYTES as u64;

/// The blob writer `index` puts: a content of its own, so a name is a blob.
fn blob_of(index: usize) -> Vec<u8> {
    vec![0xA0 + u8::try_from(index).unwrap(); INTRO_BLOB_BYTES]
}

/// An invitation published through `PublishLinkingBundle`, holding one blob
/// from each of [`WRITERS`], in that order.
fn published_with_three_blobs(node: &IntroNode) -> Invitation {
    let invitation = Invitation::now(node);
    assert_eq!(
        invitations::publish(node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    for (index, writer) in WRITERS.iter().enumerate() {
        assert_eq!(
            invitations::deliver_from(node, &invitation.temporary_id(), *writer, blob_of(index)),
            Response::PutIntro
        );
    }
    invitation
}

fn names_of(blobs: &[usize]) -> IntroBlobNames {
    let mut names: Vec<IntroBlobName> = blobs
        .iter()
        .map(|index| intro_blob_name(&blob_of(*index)))
        .collect();
    names.sort();
    IntroBlobNames::new(names).unwrap()
}

/// The blobs an honest read of `invitation` returns.
fn stored_blobs(node: &IntroNode, invitation: &Invitation) -> Vec<Vec<u8>> {
    match invitations::read(node, invitation) {
        Response::ReadIntro { blobs, .. } => blobs,
        other => panic!("not a read: {other:?}"),
    }
}

fn share_of(node: &IntroNode, writer: u32) -> u64 {
    node.intro.prefix_bytes(SourcePrefix::V4(writer))
}

/// The real confirm proof of `signer`'s temporary device key for the node
/// `node_peer`, over its own queue, `nonce` and `names`.
fn proof_by(
    signer: &Invitation,
    node_peer: &PeerId,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> [u8; 64] {
    *signer
        .temporary
        .sign_linking_confirm(&node_peer.to_bytes(), nonce, names)
        .unwrap()
        .as_bytes()
}

fn confirm_request(
    account_id: &[u8; ACCOUNT_ID_BYTES],
    names: &IntroBlobNames,
    auth_proof: [u8; 64],
    challenge_nonce: ChallengeNonce,
) -> Request {
    Request::ConfirmLinkingIntro(ConfirmLinkingIntro {
        account_id: *account_id,
        names: names.clone(),
        auth_proof,
        challenge_nonce,
    })
}

/// The honest confirm of `names` by `invitation`'s own key, on a fresh intro
/// read challenge issued to `reader`.
fn honest_confirm(
    node: &IntroNode,
    reader: &PeerId,
    invitation: &Invitation,
    names: &IntroBlobNames,
) -> Request {
    let account_id = invitation.temporary_id();
    let nonce = invitations::read_challenge(node, reader, &account_id);
    let proof = proof_by(invitation, &node.peer, &nonce, names);
    confirm_request(&account_id, names, proof, nonce)
}

#[test]
fn a_confirm_by_the_temporary_key_deletes_only_the_named_blobs() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let confirm = honest_confirm(&node, &reader, &invitation, &names_of(&[0, 2]));
    assert_eq!(
        node.handle(&reader, &confirm),
        Response::ConfirmLinkingIntro
    );
    assert_eq!(stored_blobs(&node, &invitation), vec![blob_of(1)]);
    assert_eq!(invitations::stored_intro_rows(&node), 1);
}

#[test]
fn a_confirm_frees_the_shares_of_the_writers_of_the_deleted_blobs_only() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    for writer in WRITERS {
        assert_eq!(share_of(&node, writer), BLOB);
    }
    let reader = PeerId::random();
    let confirm = honest_confirm(&node, &reader, &invitation, &names_of(&[0, 2]));
    assert_eq!(
        node.handle(&reader, &confirm),
        Response::ConfirmLinkingIntro
    );
    assert_eq!(share_of(&node, WRITERS[0]), 0);
    assert_eq!(share_of(&node, WRITERS[1]), BLOB);
    assert_eq!(share_of(&node, WRITERS[2]), 0);
}

/// A name the queue does not hold (a blob already confirmed, or never
/// served) deletes nothing and is not an error, so the answer tells nothing
/// about how many blobs went.
#[test]
fn a_confirm_of_a_name_the_queue_does_not_hold_is_confirmed_and_deletes_nothing() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let unknown = IntroBlobNames::new(vec![IntroBlobName::new([0x01; 32])]).unwrap();
    let confirm = honest_confirm(&node, &reader, &invitation, &unknown);
    assert_eq!(
        node.handle(&reader, &confirm),
        Response::ConfirmLinkingIntro
    );
    assert_eq!(stored_blobs(&node, &invitation).len(), 3);
}

/// The nonce is spent by the first confirm. The replay comes after a writer
/// stored the same content again, so a replay that was served would delete
/// it.
#[test]
fn a_replayed_confirm_is_denied_and_deletes_nothing() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let confirm = honest_confirm(&node, &reader, &invitation, &names_of(&[0]));
    assert_eq!(
        node.handle(&reader, &confirm),
        Response::ConfirmLinkingIntro
    );
    assert_eq!(
        invitations::deliver_from(&node, &invitation.temporary_id(), 84, blob_of(0)),
        Response::PutIntro
    );
    assert_eq!(node.handle(&reader, &confirm), denied());
    assert_eq!(stored_blobs(&node, &invitation).len(), 3);
}

/// The confirm redeems the intro read purpose (ADR 0021 section 2.4): a
/// nonce a read already spent is gone for the confirm too.
#[test]
fn a_nonce_spent_by_a_read_cannot_confirm() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let account_id = invitation.temporary_id();
    let nonce = invitations::read_challenge(&node, &reader, &account_id);
    let read_proof = invitation
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &nonce)
        .unwrap();
    let read = invitations::read_with(&node, &reader, &account_id, *read_proof.as_bytes(), nonce);
    assert!(matches!(read, Response::ReadIntro { .. }));
    let names = names_of(&[0]);
    let proof = proof_by(&invitation, &node.peer, &nonce, &names);
    let confirm = confirm_request(&account_id, &names, proof, nonce);
    assert_eq!(node.handle(&reader, &confirm), denied());
    assert_eq!(stored_blobs(&node, &invitation).len(), 3);
}

#[test]
fn a_nonce_issued_to_another_peer_cannot_confirm() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let issued_to = PeerId::random();
    let confirm = honest_confirm(&node, &issued_to, &invitation, &names_of(&[0]));
    assert_eq!(node.handle(&PeerId::random(), &confirm), denied());
    assert_eq!(stored_blobs(&node, &invitation).len(), 3);
}

/// A `LinkingClose` challenge of the same queue has another purpose.
#[test]
fn a_close_challenge_cannot_confirm() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let account_id = invitation.temporary_id();
    let nonce = invitations::close_challenge(&node, &reader, &account_id);
    let names = names_of(&[0]);
    let proof = proof_by(&invitation, &node.peer, &nonce, &names);
    let confirm = confirm_request(&account_id, &names, proof, nonce);
    assert_eq!(node.handle(&reader, &confirm), denied());
    assert_eq!(stored_blobs(&node, &invitation).len(), 3);
}

/// The proof of one temporary key covers its own queue only: presented for
/// another temporary queue, on a nonce issued for that queue, it is refused
/// and neither queue loses a blob.
#[test]
fn a_valid_proof_for_one_queue_is_denied_on_another() {
    let node = IntroNode::new(&[]);
    let signer = published_with_three_blobs(&node);
    let victim = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let nonce = invitations::read_challenge(&node, &reader, &victim.temporary_id());
    let names = names_of(&[0, 1, 2]);
    let proof = proof_by(&signer, &node.peer, &nonce, &names);
    let confirm = confirm_request(&victim.temporary_id(), &names, proof, nonce);
    assert_eq!(node.handle(&reader, &confirm), denied());
    assert_eq!(stored_blobs(&node, &victim).len(), 3);
    assert_eq!(stored_blobs(&node, &signer).len(), 3);
}

/// The nonce is bound to the queue it was issued for. The proof is the
/// owner's own and valid for its queue; only the nonce was issued for
/// another queue, so the subject check of the nonce is what refuses it.
#[test]
fn a_nonce_issued_for_one_queue_cannot_confirm_another() {
    let node = IntroNode::new(&[]);
    let other = published_with_three_blobs(&node);
    let owner = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let nonce = invitations::read_challenge(&node, &reader, &other.temporary_id());
    let names = names_of(&[0]);
    let proof = proof_by(&owner, &node.peer, &nonce, &names);
    let confirm = confirm_request(&owner.temporary_id(), &names, proof, nonce);
    assert_eq!(node.handle(&reader, &confirm), denied());
    assert_eq!(stored_blobs(&node, &owner).len(), 3);
}

#[test]
fn a_proof_made_for_another_node_is_denied() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let account_id = invitation.temporary_id();
    let nonce = invitations::read_challenge(&node, &reader, &account_id);
    let names = names_of(&[0]);
    let proof = proof_by(&invitation, &PeerId::random(), &nonce, &names);
    let confirm = confirm_request(&account_id, &names, proof, nonce);
    assert_eq!(node.handle(&reader, &confirm), denied());
    assert_eq!(stored_blobs(&node, &invitation).len(), 3);
}

/// The names are signed: a proof over one name does not confirm a list that
/// adds another.
#[test]
fn a_proof_over_other_names_is_denied() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let account_id = invitation.temporary_id();
    let nonce = invitations::read_challenge(&node, &reader, &account_id);
    let proof = proof_by(&invitation, &node.peer, &nonce, &names_of(&[0]));
    let confirm = confirm_request(&account_id, &names_of(&[0, 1]), proof, nonce);
    assert_eq!(node.handle(&reader, &confirm), denied());
    assert_eq!(stored_blobs(&node, &invitation).len(), 3);
}

/// The nonce and the proof are made while the queue is live; the confirm
/// comes after the honest `CloseLinking`. It is refused and binds or stores
/// nothing.
#[test]
fn a_confirm_after_close_is_denied_even_with_a_valid_proof() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    let reader = PeerId::random();
    let confirm = honest_confirm(&node, &reader, &invitation, &names_of(&[0]));
    assert_eq!(
        invitations::close(&node, &invitation),
        Response::CloseLinking
    );
    assert_eq!(node.handle(&reader, &confirm), denied());
    invitations::assert_nothing_bound(&node, &invitation);
    assert_eq!(invitations::stored_intro_rows(&node), 0);
}

/// After the grace (ADR 0025 section 2.6.3) the queue is gone: a confirm on
/// a fresh nonce with a valid proof is refused and binds or stores nothing.
#[test]
fn a_confirm_after_expiry_is_denied_even_with_a_valid_proof() {
    let node = IntroNode::new(&[]);
    let invitation = published_with_three_blobs(&node);
    invitations::advance_ms(&node, LIFETIME_MS);
    let reader = PeerId::random();
    let confirm = honest_confirm(&node, &reader, &invitation, &names_of(&[0]));
    assert_eq!(node.handle(&reader, &confirm), denied());
    invitations::assert_nothing_bound(&node, &invitation);
    assert_eq!(invitations::stored_intro_rows(&node), 0);
}

/// The blob of the `index`-th writer of a queue filled past one read.
fn paging_blob(index: usize) -> Vec<u8> {
    vec![u8::try_from(index + 1).unwrap(); INTRO_BLOB_BYTES]
}

/// The window of the confirm: it hashes and deletes only within
/// the oldest `MAX_GET_BLOBS` blobs, the ones a read returns. A blob past
/// them is not deleted even when named, and is served once the window before
/// it is confirmed.
#[test]
fn a_confirm_deletes_nothing_past_the_oldest_window_of_a_read() {
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        invitations::publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    let past_the_window = MAX_GET_BLOBS;
    for index in 0..=past_the_window {
        let writer = 1_000 + u32::try_from(index).unwrap();
        assert_eq!(
            invitations::deliver_from(
                &node,
                &invitation.temporary_id(),
                writer,
                paging_blob(index)
            ),
            Response::PutIntro,
            "blob {index}"
        );
    }
    let name_of = |indexes: &mut dyn Iterator<Item = usize>| {
        let mut names: Vec<IntroBlobName> = indexes
            .map(|index| intro_blob_name(&paging_blob(index)))
            .collect();
        names.sort();
        IntroBlobNames::new(names).unwrap()
    };
    let reader = PeerId::random();
    let beyond = name_of(&mut std::iter::once(past_the_window));
    let confirm = honest_confirm(&node, &reader, &invitation, &beyond);
    assert_eq!(
        node.handle(&reader, &confirm),
        Response::ConfirmLinkingIntro
    );
    assert_eq!(
        invitations::stored_intro_rows(&node),
        MAX_GET_BLOBS + 1,
        "a blob past the window was deleted"
    );
    let window = name_of(&mut (0..MAX_GET_BLOBS));
    let confirm = honest_confirm(&node, &reader, &invitation, &window);
    assert_eq!(
        node.handle(&reader, &confirm),
        Response::ConfirmLinkingIntro
    );
    assert_eq!(
        stored_blobs(&node, &invitation),
        vec![paging_blob(past_the_window)]
    );
}
