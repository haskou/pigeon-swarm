// SPDX-License-Identifier: AGPL-3.0-only
//! Rule R3 of ADR 0011 section 2.6 on real profiles: a `0x01` record,
//! made by a first message, sends only after one `DeviceList` fetched from a
//! node shows its key as the active holder of its id. Real `SQLCipher` files,
//! real libsignal sessions, real signed records; the only doubles are the
//! directory connections, which serve what a node would, or fail the way a node
//! that does not answer does, and count what is asked of them.
//!
//! Bob is the responder: Alice's first message made his `0x01` record of her
//! device, and her directory (`alice.served`) is the node he fetches from.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::identifiers::NetworkId as SdkNetworkId;
use crate::size_class::SizeClass as SdkSizeClass;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use pigeon_crypto::error::DirectoryError;
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};

use super::{grants, send_conflict::OtherHandle, *};
use crate::scripted::device_list_fetches;
use crate::{
    error::PeerBundleCause, port::DirectoryNode, profile::sessions::device_send::test_hook,
    scripted::ScriptedNode,
};

/// Alice's own device, the only entry of the list she published.
pub(super) fn alices_devices(alice: &Party) -> DeviceSet {
    let mut devices = DeviceSet::new();
    let key = alice.profile.signer().public_key().unwrap();
    devices.add(alice.account.device_id(), key).unwrap();
    devices
}

/// A `DeviceList` of Alice's account at `version`, signed by her account keys.
pub(super) fn alices_list(alice: &Party, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let identity = alice.account.identity().unwrap();
    let identity_pq = alice.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    signing::device_list(&signer, version, devices).unwrap()
}

/// Alice's list at `version` with her key revoked, and a new device holding her
/// id when `reuse_the_id` is set.
pub(super) fn alices_revoking_list(alice: &Party, version: u64, reuse_the_id: bool) -> Vec<u8> {
    let mut devices = alices_devices(alice);
    devices
        .revoke(&alice.profile.signer().public_key().unwrap())
        .unwrap();
    if reuse_the_id {
        let newcomer = DeviceAuthKey::generate_for_tests().unwrap();
        devices
            .add(alice.account.device_id(), newcomer.public_key().unwrap())
            .unwrap();
    }
    alices_list(alice, version, &devices)
}

/// What the node serves for Alice's `DeviceList` from now on.
pub(super) async fn serve_list(alice: &mut Party, list: Vec<u8>) {
    alice
        .served
        .publish_record_proto(
            RecordKind::DeviceList,
            list,
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
}

/// `from` seals `plaintext` for the device of `to` through `directory`.
pub(super) async fn send_through<N: DirectoryNode>(
    from: &Party,
    directory: &mut DirectoryClient<N>,
    to: &Party,
    plaintext: &[u8],
) -> Result<Vec<u8>, SdkError> {
    from.holds_the_contact(to);
    let handle = from.profile.device_account().unwrap();
    from.profile
        .seal_for_device(
            &handle,
            directory,
            &to.account_id(),
            SdkDeviceId::from_crypto(to.account.device_id()),
            plaintext,
            crate::test_network::SENT_MS,
            &SdkNetworkId::from_proto(public()),
            SdkSizeClass::MailboxPut,
            clock(),
            None,
        )
        .await
}

/// A directory node that answers `answers` in order and then nothing.
fn node_answering(answers: Vec<DirectoryResponse>) -> DirectoryClient<ScriptedNode> {
    DirectoryClient::new(ScriptedNode::answering(answers))
}

/// The `DeviceList` bytes the profile of `owner` holds for `of`.
pub(super) fn held_list_bytes(owner: &Party, of: &Party) -> Vec<u8> {
    owner
        .profile
        .contact_crypto(&of.account_id())
        .unwrap()
        .unwrap()
        .device_list_bytes()
        .to_vec()
}

#[tokio::test]
async fn a_bound_record_does_not_send_before_confirmation() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    let row_before = bob.row_for(&alice).unwrap();
    let list_before = held_list_bytes(&bob, &alice);
    // The list that came with the first message shows her key as the active
    // holder: it is not enough.
    assert!(
        bob.profile
            .contact_crypto(&alice.account_id())
            .unwrap()
            .unwrap()
            .device_list_crypto()
            .active_device(alice.account.device_id())
            .is_some()
    );
    let silent = vec![];
    let not_found = vec![DirectoryResponse::error(ErrorCode::NotFound)];

    for answers in [silent, not_found] {
        let mut node = node_answering(answers);
        let refused = send_through(&bob, &mut node, &alice, b"a reply").await;

        assert!(
            matches!(refused, Err(SdkError::Transport(_))),
            "{refused:?}"
        );
        assert_eq!(device_list_fetches(&node.node().requests), 1);
        assert_eq!(node.node().requests.len(), 1, "no bundle, no identity doc");
        assert!(bob.row_for(&alice).unwrap() == row_before, "still 0x01");
        assert_eq!(held_list_bytes(&bob, &alice), list_before);
    }

    // The node answers: the same message goes out and the record is `0x02`.
    let reply = send(&bob, &mut alice, b"a reply").await.unwrap();
    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"a reply");
}

#[tokio::test]
async fn a_record_bound_by_a_first_message_is_still_unconfirmed_after_a_restart() {
    let (mut alice, mut bob) = bob_bound_alices_first_message().await;
    bob.restart();
    let row_before = bob.row_for(&alice).unwrap();
    assert_eq!(row_before[0], BOUND_NOT_CONFIRMED);
    let mut silent = node_answering(vec![]);

    let refused = send_through(&bob, &mut silent, &alice, b"a reply").await;

    assert!(
        matches!(refused, Err(SdkError::Transport(_))),
        "{refused:?}"
    );
    assert!(
        bob.row_for(&alice).unwrap() == row_before,
        "nothing changed"
    );
    assert_eq!(
        silent.node().requests.len(),
        1,
        "exactly one request, no bundle and no one-time prekey"
    );
    assert_eq!(device_list_fetches(&silent.node().requests), 1);
    // A restart between the failed fetch and the retry changes nothing: the
    // next send fetches and confirms.
    bob.restart();
    let reply = send(&bob, &mut alice, b"a reply").await.unwrap();
    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"a reply");
}

#[tokio::test]
async fn no_grant_goes_out_on_an_unconfirmed_record_before_the_fetch_confirms_it() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    grants::may_grant(&bob, &alice);
    let row_before = bob.row_for(&alice).unwrap();
    let mut silent = node_answering(vec![]);

    let (peer, device_id) = (alice.account_id(), alice.account.device_id());
    let grant = grants::grant_only_through(&bob, &mut silent, &peer, device_id).await;
    let control = send_through(&bob, &mut silent, &alice, b"a control message").await;

    assert!(matches!(grant, Err(SdkError::Transport(_))), "{grant:?}");
    assert!(matches!(control, Err(SdkError::Transport(_))));
    assert!(
        bob.row_for(&alice).unwrap() == row_before,
        "no ratchet step"
    );
    assert_eq!(
        silent.node().requests.len(),
        2,
        "one request per send, no bundle and no one-time prekey"
    );
    assert_eq!(device_list_fetches(&silent.node().requests), 2);
    // Once a node confirms, a grant-only message goes like any other.
    let confirmed = grants::grant_only(&bob, &mut alice).await;
    assert!(confirmed.is_ok(), "{confirmed:?}");
    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);
}

#[tokio::test]
async fn the_first_reply_fetches_the_device_list_once_and_no_bundle() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    let requests_before = requests_made(&alice.served);

    let reply = send(&bob, &mut alice, b"first reply").await.unwrap();

    let asked = &alice.served.node().requests[requests_before..];
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(
        matches!(
            asked[0],
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        ),
        "{asked:?}"
    );
    assert_eq!(bundle_fetches(&alice.served), 0, "no one-time prekey spent");
    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);
    assert!(!starts_session(&reply), "the reply is a ratchet message");

    let requests_after_first = requests_made(&alice.served);
    let second = send(&bob, &mut alice, b"second reply").await.unwrap();
    assert_eq!(
        requests_made(&alice.served),
        requests_after_first,
        "a confirmed record asks the directory for nothing"
    );
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"first reply");
    assert_eq!(open(&alice, &second).unwrap().as_slice(), b"second reply");
}

#[tokio::test]
async fn a_confirmation_stays_after_a_restart_and_the_new_open_asks_for_the_list_once() {
    let (mut alice, mut bob) = bob_bound_alices_first_message().await;
    send(&bob, &mut alice, b"confirms").await.unwrap();
    bob.restart();
    let requests_before = requests_made(&alice.served);

    let after = send(&bob, &mut alice, b"after the restart").await.unwrap();

    // The record stays `0x02`, so no bundle is asked; the first send of the new
    // open asks for the list once (spec section 3.11.4, rule R4).
    assert_eq!(requests_made(&alice.served), requests_before + 1);
    assert_eq!(bundle_fetches(&alice.served), 0);
    assert!(open(&alice, &after).is_ok());
}

#[tokio::test]
async fn no_reply_goes_to_a_device_the_fetched_list_revokes() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    grants::may_grant(&bob, &alice);
    let revoking = alices_revoking_list(&alice, FIRST_VERSION + 1, false);
    serve_list(&mut alice, revoking).await;
    let requests_before = requests_made(&alice.served);

    let refused = send(&bob, &mut alice, b"to a revoked device").await;
    let grant = grants::grant_only(&bob, &mut alice).await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerBundle(PeerBundleCause(
                DirectoryError::DeviceNotActive
            )))
        ),
        "{refused:?}"
    );
    assert!(matches!(
        grant,
        Err(SdkError::PeerBundle(PeerBundleCause(
            DirectoryError::DeviceNotActive
        )))
    ));
    assert_eq!(bundle_fetches(&alice.served), 0, "no new session either");
    assert_eq!(
        requests_made(&alice.served) - requests_before,
        1,
        "one fetch; the revocation is held, so the second send asks nothing"
    );
    assert!(
        bob.row_for(&alice).is_none(),
        "the revoked key lost its row, never `0x02`"
    );
    let held = bob
        .profile
        .contact_crypto(&alice.account_id())
        .unwrap()
        .unwrap();
    assert!(
        held.device_list_crypto()
            .active_device(alice.account.device_id())
            .is_none(),
        "the contact kept what the list taught"
    );
}

#[tokio::test]
async fn a_reply_never_uses_a_session_created_by_a_stale_first_message_for_the_current_holder() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    let id_reuse = alices_revoking_list(&alice, FIRST_VERSION + 1, true);
    serve_list(&mut alice, id_reuse).await;

    let refused = send(&bob, &mut alice, b"to the old holder of the id").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerBundle(PeerBundleCause(
                DirectoryError::DeviceNotActive
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(bundle_fetches(&alice.served), 0);
    assert!(bob.row_for(&alice).is_none(), "the old holder lost its row");
}

#[tokio::test]
async fn the_list_that_came_with_the_first_message_cannot_confirm_a_session() {
    // The record was bound from version 1, which the first message carried;
    // Bob then accepted version 2 (non-revoking) by `accept_contact`, so the
    // list at the node, version 1, is older than the one he holds.
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    let newer = alices_list(&alice, FIRST_VERSION + 1, &alices_devices(&alice));
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.identity_doc, &newer)
        .unwrap();
    let row_before = bob.row_for(&alice).unwrap();
    let list_before = held_list_bytes(&bob, &alice);

    let refused = send(&bob, &mut alice, b"a reply").await;

    assert!(
        matches!(refused, Err(SdkError::SessionNotConfirmed)),
        "an answer older than the held list proves nothing: {refused:?}"
    );
    assert!(bob.row_for(&alice).unwrap() == row_before, "still 0x01");
    assert_eq!(held_list_bytes(&bob, &alice), list_before);
    assert_eq!(bundle_fetches(&alice.served), 0);
}

#[tokio::test]
async fn an_older_answer_that_revokes_the_key_drops_the_message_and_is_kept() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    // Bob holds version 3 that still lists the key; the node serves the older
    // version 2 that revokes it (a revocation never goes away, point 6).
    let revoking_two = alices_revoking_list(&alice, FIRST_VERSION + 1, false);
    let newer = alices_list(&alice, FIRST_VERSION + 2, &alices_devices(&alice));
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.identity_doc, &newer)
        .unwrap();
    serve_list(&mut alice, revoking_two).await;

    let refused = send(&bob, &mut alice, b"a reply").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerBundle(PeerBundleCause(
                DirectoryError::DeviceNotActive
            )))
        ),
        "{refused:?}"
    );
    assert!(
        bob.row_for(&alice).is_none(),
        "what the older answer taught deleted the row"
    );
    let held = bob
        .profile
        .contact_crypto(&alice.account_id())
        .unwrap()
        .unwrap();
    assert!(
        held.device_list_crypto()
            .active_device(alice.account.device_id())
            .is_none()
    );
}

#[tokio::test]
async fn a_fork_of_the_held_list_never_confirms() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    // Another list signed for the held version: Alice's device and a second one.
    let mut devices = alices_devices(&alice);
    devices
        .add(
            DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    let fork = alices_list(&alice, FIRST_VERSION, &devices);
    serve_list(&mut alice, fork).await;
    let row_before = bob.row_for(&alice).unwrap();
    let list_before = held_list_bytes(&bob, &alice);

    let refused = send(&bob, &mut alice, b"a reply").await;

    // The outcome is pinned, not the variant of the refusal (a fork refusal may
    // change its error): nothing is sealed, the key is not dropped as revoked
    // and nothing is stored.
    assert!(refused.is_err(), "{refused:?}");
    assert!(
        !matches!(
            refused,
            Err(SdkError::PeerBundle(PeerBundleCause(
                DirectoryError::DeviceNotActive
            )))
        ),
        "a fork is not a revocation: {refused:?}"
    );
    assert!(bob.row_for(&alice).unwrap() == row_before, "still 0x01");
    assert_eq!(held_list_bytes(&bob, &alice), list_before);
    assert_eq!(bundle_fetches(&alice.served), 0);
}

#[tokio::test]
async fn a_list_that_does_not_verify_never_confirms() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    alice.served.node_mut().serve_altered_records = true;
    let row_before = bob.row_for(&alice).unwrap();

    let refused = send(&bob, &mut alice, b"a reply").await;

    assert!(
        matches!(refused, Err(SdkError::PeerRecord(_))),
        "{refused:?}"
    );
    assert!(
        bob.row_for(&alice).unwrap() == row_before,
        "the row is unchanged"
    );
}

#[tokio::test]
async fn a_newer_list_that_keeps_the_key_confirms_and_is_stored_with_the_byte() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    let newer = alices_list(&alice, FIRST_VERSION + 1, &alices_devices(&alice));
    serve_list(&mut alice, newer.clone()).await;

    let reply = send(&bob, &mut alice, b"a reply").await.unwrap();

    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);
    assert_eq!(
        held_list_bytes(&bob, &alice),
        newer,
        "list and byte together"
    );
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"a reply");
}

#[tokio::test]
async fn a_send_that_loses_its_commit_after_confirming_fetches_no_second_list() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    let other = OtherHandle::of(&bob, &alice);
    let rounds = Rc::new(Cell::new(0_usize));
    let from_other = Rc::new(RefCell::new(None));
    let _hook = test_hook::set({
        let (rounds, from_other) = (Rc::clone(&rounds), Rc::clone(&from_other));
        move || {
            rounds.set(rounds.get() + 1);
            // Run 1 is the confirmation, run 2 the first commit of the seal.
            if rounds.get() == 2 {
                // The confirmation is stored; another handle sends on the
                // confirmed record before this send commits its step.
                *from_other.borrow_mut() = Some(other.seal(b"from the other handle"));
            }
        }
    });
    let requests_before = requests_made(&alice.served);

    let reply = send(&bob, &mut alice, b"from this handle").await.unwrap();

    assert_eq!(rounds.get(), 3, "the confirmation, a lost commit, a win");
    assert_eq!(
        requests_made(&alice.served) - requests_before,
        1,
        "one fetch for the whole send"
    );
    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);
    let from_other = from_other.take().unwrap();
    assert_eq!(
        open(&alice, &from_other).unwrap().as_slice(),
        b"from the other handle"
    );
    assert_eq!(
        open(&alice, &reply).unwrap().as_slice(),
        b"from this handle"
    );
}

#[tokio::test]
async fn a_fork_that_teaches_a_revocation_is_stored_and_never_confirms() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    // Another list for the held version: Alice's device stays active, and a
    // second device is listed as revoked, which the contact has not learned.
    let mut devices = alices_devices(&alice);
    let second = pigeon_crypto::mothers::device_auth_public_key();
    devices.add(DeviceId::new(2).unwrap(), second).unwrap();
    devices.revoke(&second).unwrap();
    let fork = alices_list(&alice, FIRST_VERSION, &devices);
    serve_list(&mut alice, fork).await;
    let row_before = bob.row_for(&alice).unwrap();

    let refused = send(&bob, &mut alice, b"a reply").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerEquivocation {
                kind: crate::identifiers::RecordKind::DeviceList
            })
        ),
        "{refused:?}"
    );
    assert!(
        bob.row_for(&alice).unwrap() == row_before,
        "still 0x01: the key the fork revoked is another one"
    );
    let held = bob
        .profile
        .contact_crypto(&alice.account_id())
        .unwrap()
        .unwrap();
    assert!(
        held.device_list_crypto()
            .active_device(DeviceId::new(2).unwrap())
            .is_none(),
        "the revocation the fork taught is kept"
    );
}

#[tokio::test]
async fn a_confirmation_that_loses_the_contact_swap_reads_again_and_fetches_no_second_list() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    let newer = alices_list(&alice, FIRST_VERSION + 1, &alices_devices(&alice));
    serve_list(&mut alice, newer.clone()).await;
    let other = OtherHandle::of(&bob, &alice);
    let (alice_id, alice_doc) = (alice.account_id(), alice.identity_doc.clone());
    let rounds = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let (rounds, newer) = (Rc::clone(&rounds), newer.clone());
        move || {
            rounds.set(rounds.get() + 1);
            if rounds.get() == 1 {
                // Another handle stores the newer list between this send's read
                // of the contact and its confirmation: the swap is lost.
                other
                    .profile
                    .accept_contact_crypto(&alice_id, &alice_doc, &newer)
                    .unwrap();
            }
        }
    });
    let requests_before = requests_made(&alice.served);

    let reply = send(&bob, &mut alice, b"a reply").await.unwrap();

    assert_eq!(
        requests_made(&alice.served) - requests_before,
        1,
        "the second round confirms with the list already fetched"
    );
    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);
    assert_eq!(held_list_bytes(&bob, &alice), newer);
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"a reply");
}

#[tokio::test]
async fn an_older_answer_that_teaches_a_revocation_of_another_device_is_stored_and_does_not_confirm()
 {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    // Bob holds version 3 with a second device active; the node serves the older
    // version 2, which revokes that second device and keeps Alice's key active.
    let second = pigeon_crypto::mothers::device_auth_public_key();
    let mut with_second = alices_devices(&alice);
    with_second.add(DeviceId::new(2).unwrap(), second).unwrap();
    let mut second_revoked = with_second.clone();
    second_revoked.revoke(&second).unwrap();
    let held_three = alices_list(&alice, FIRST_VERSION + 2, &with_second);
    let served_two = alices_list(&alice, FIRST_VERSION + 1, &second_revoked);
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.identity_doc, &held_three)
        .unwrap();
    serve_list(&mut alice, served_two).await;
    let row_before = bob.row_for(&alice).unwrap();

    let refused = send(&bob, &mut alice, b"a reply").await;

    assert!(
        matches!(refused, Err(SdkError::SessionNotConfirmed)),
        "{refused:?}"
    );
    assert!(
        bob.row_for(&alice).unwrap() == row_before,
        "still 0x01: the key the older list revoked is another one"
    );
    let held = bob
        .profile
        .contact_crypto(&alice.account_id())
        .unwrap()
        .unwrap();
    assert!(
        held.device_list_crypto()
            .active_device(DeviceId::new(2).unwrap())
            .is_none(),
        "the revocation the older list taught is kept"
    );
    assert_eq!(
        held_list_bytes(&bob, &alice),
        held_three,
        "newest list kept"
    );
}

#[tokio::test]
async fn a_revocation_stored_in_the_gap_before_the_confirmation_deletes_the_record_and_confirms_nothing()
 {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    // The node serves the honest list, which would confirm; another handle stores
    // a list that revokes the key after this send read the contact and before the
    // confirmation is stored. The byte must not be stored against the older read.
    let revoking = alices_revoking_list(&alice, FIRST_VERSION + 1, false);
    let other = OtherHandle::of(&bob, &alice);
    let (alice_id, alice_doc) = (alice.account_id(), alice.identity_doc.clone());
    let rounds = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let rounds = Rc::clone(&rounds);
        move || {
            rounds.set(rounds.get() + 1);
            if rounds.get() == 1 {
                other
                    .profile
                    .accept_contact_crypto(&alice_id, &alice_doc, &revoking)
                    .unwrap();
            }
        }
    });

    let refused = send(&bob, &mut alice, b"a reply").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerBundle(PeerBundleCause(
                DirectoryError::DeviceNotActive
            )))
        ),
        "{refused:?}"
    );
    assert!(
        bob.row_for(&alice).is_none(),
        "the revoked key lost its row, never `0x02`"
    );
    assert_eq!(bundle_fetches(&alice.served), 0);
}
