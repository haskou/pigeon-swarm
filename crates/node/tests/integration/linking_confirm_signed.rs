// SPDX-License-Identifier: AGPL-3.0-only
//! `ConfirmLinkingIntro` with the real signer of the temporary device key,
//! `TemporaryIdentity::sign_linking_confirm` (ADR 0025 sections 2.1 and 2.6.8,
//! card PS-827), through the node's request handler.
//!
//! Every invitation is published through the real `PublishLinkingBundle`, so
//! its queue is bound to the device key of a verified bundle. Each refusal
//! below carries a proof that is valid for something (its own queue, another
//! node, other names, another nonce), so the refusal comes from the check the
//! test names and not from a bad signature. A refused confirm deletes nothing:
//! the blobs are still served by an honest read afterwards.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use common::{
    intro_node::{INTRO_BLOB_BYTES, IntroNode, denied},
    linking::{self as invitations, Invitation, LIFETIME_MS},
};
use libp2p::PeerId;
use pigeon_node::{connection_gate::SourcePrefix, intro::blob_name::intro_blob_name};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ConfirmLinkingIntro, IntroBlobName, IntroBlobNames, Request, Response,
        limits::{ACCOUNT_ID_BYTES, MAX_GET_BLOBS},
    },
};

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

/// The window of SL-PS827 item 3: the confirm hashes and deletes only within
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
