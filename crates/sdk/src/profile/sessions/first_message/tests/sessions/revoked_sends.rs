// SPDX-License-Identifier: AGPL-3.0-only
//! A send against a revocation that another handle commits meanwhile (PS-348,
//! ADR 0011 section 2.6 points 6.5 and R4; cases B5, B6 and B9 of the holder of
//! the card). A blob must not leave for a key that was revoked after the send
//! read the contact, and a row must not come back under it: the session row is
//! committed in the transaction that checks the stored contact against the one
//! the holder was read from.
//!
//! The second handle is a real second `Profile` of the same file
//! ([`OtherHandle`]); the gaps are the hook between seal and commit and a node
//! that answers a bundle request only after the other handle has written.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthKey, error::DirectoryError,
    identity_records::device_list::DeviceStatus,
};
use pigeon_proto::directory::DirectoryResponse;

use super::{
    confirmation::{alices_devices, alices_list, send_through, serve_list},
    revoked_support::*,
    send_conflict::OtherHandle,
    *,
};
use crate::{
    error::TransportError, port::DirectoryNode, profile::sessions::device_send::test_hook,
    scripted::MemoryDirectory,
};

thread_local! {
    /// What runs when the next `FetchBundle` request reaches the node: another
    /// handle writing while the send awaits the bundle.
    static ON_FETCH_BUNDLE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    /// What runs when the next `FetchRecord` request for a `DeviceList` reaches
    /// the node: another handle writing after the send read the contact and
    /// before the answer is decided.
    static ON_FETCH_DEVICE_LIST: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// A directory that runs the hook of the test once, when it is asked for a
/// bundle, and then answers like [`MemoryDirectory`].
struct SlowBundleDirectory(MemoryDirectory);

impl DirectoryNode for SlowBundleDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        self.0.node_peer_id()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &crate::port::ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        if matches!(request, DirectoryRequest::FetchBundle { .. })
            && let Some(hook) = ON_FETCH_BUNDLE.take()
        {
            hook();
        }
        if matches!(
            request,
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        ) && let Some(hook) = ON_FETCH_DEVICE_LIST.take()
        {
            hook();
        }
        self.0.request(request, via)
    }
}

/// The directory of `party`, wrapped so that the next bundle request runs
/// `hook`.
fn directory_that_writes_during_the_bundle_fetch(
    party: &mut Party,
    hook: impl FnOnce() + 'static,
) -> DirectoryClient<SlowBundleDirectory> {
    ON_FETCH_BUNDLE.set(Some(Box::new(hook)));
    let served = std::mem::replace(
        &mut party.served,
        DirectoryClient::new(MemoryDirectory::default()),
    );
    DirectoryClient::new(SlowBundleDirectory(served.into_node()))
}

/// As [`directory_that_writes_during_the_bundle_fetch`], for the request of the
/// `DeviceList`.
fn directory_that_writes_during_the_list_fetch(
    party: &mut Party,
    hook: impl FnOnce() + 'static,
) -> DirectoryClient<SlowBundleDirectory> {
    ON_FETCH_DEVICE_LIST.set(Some(Box::new(hook)));
    let served = std::mem::replace(
        &mut party.served,
        DirectoryClient::new(MemoryDirectory::default()),
    );
    DirectoryClient::new(SlowBundleDirectory(served.into_node()))
}

fn requests_of(directory: &DirectoryClient<SlowBundleDirectory>) -> usize {
    directory.node().0.requests.len()
}

fn bundle_fetches_of(directory: &DirectoryClient<SlowBundleDirectory>) -> usize {
    directory
        .node()
        .0
        .requests
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
        .count()
}

fn is_device_not_active<T>(result: &Result<T, SdkError>) -> bool {
    matches!(
        result,
        Err(SdkError::PeerBundle(DirectoryError::DeviceNotActive))
    )
}

#[tokio::test]
async fn a_revocation_stored_between_the_seal_and_the_commit_of_a_send_drops_the_blob() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    let other = OtherHandle::of(&alice, &bob);
    let (bob_id, bob_doc) = (bob.account_id(), bob.identity_doc.clone());
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    let rounds = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let rounds = Rc::clone(&rounds);
        move || {
            rounds.set(rounds.get() + 1);
            if rounds.get() == 1 {
                other
                    .profile
                    .accept_contact(&bob_id, &bob_doc, &revoking)
                    .unwrap();
            }
        }
    });
    let requests_before = requests_made(&bob.served);

    let refused = send(&alice, &mut bob, b"second").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(rounds.get(), 1, "the lost round was not sealed again");
    assert!(
        alice.row_for(&bob).is_none(),
        "no row came back under the key"
    );
    assert_eq!(requests_made(&bob.served), requests_before, "no fetch");
}

#[tokio::test]
async fn a_revocation_stored_between_the_bundle_and_the_commit_of_a_first_send_drops_the_blob() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    // Alice holds no row and no contact: the send starts a new state from a
    // bundle, on the contact it has just stored.
    let other = OtherHandle::of(&alice, &bob);
    let (bob_id, bob_doc) = (bob.account_id(), bob.identity_doc.clone());
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    let rounds = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let rounds = Rc::clone(&rounds);
        move || {
            rounds.set(rounds.get() + 1);
            if rounds.get() == 1 {
                other
                    .profile
                    .accept_contact(&bob_id, &bob_doc, &revoking)
                    .unwrap();
            }
        }
    });

    let refused = send(&alice, &mut bob, b"first send").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(rounds.get(), 1, "the lost round was not sealed again");
    assert_eq!(alice.session_row_count(), 0, "no row under the revoked key");
    assert_eq!(
        bundle_fetches(&bob.served),
        1,
        "the bundle of the lost round"
    );
    let requests = requests_made(&bob.served);
    let retried = send(&alice, &mut bob, b"first send").await;
    assert!(is_device_not_active(&retried), "{retried:?}");
    assert_eq!(
        requests_made(&bob.served),
        requests,
        "the retry asks nothing"
    );
    assert_eq!(alice.session_row_count(), 0, "still no session");
}

#[tokio::test]
async fn a_kept_message_retried_after_the_revocation_commit_is_refused_with_nothing_sealed() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    learn(&alice, &bob, &revoking_list(&bob, FIRST_VERSION + 1)).unwrap();
    let requests_before = requests_made(&bob.served);

    let retried = send(&alice, &mut bob, b"the message the caller kept").await;

    assert!(is_device_not_active(&retried), "{retried:?}");
    assert_eq!(requests_made(&bob.served), requests_before, "no bundle");
    assert_eq!(alice.session_row_count(), 0, "no session was started");
}

#[tokio::test]
async fn a_send_whose_bundle_wait_ends_after_a_revocation_stores_no_row_and_no_blob() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    // Bob's account published version 3 from a device that had not seen the
    // revocation yet: it lists the key as active, and joins keep the tombstone.
    let stale_view = alices_list(&bob, FIRST_VERSION + 2, &alices_devices(&bob));
    serve_list(&mut bob, stale_view).await;
    let other = OtherHandle::of(&alice, &bob);
    let (bob_id, bob_doc) = (bob.account_id(), bob.identity_doc.clone());
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    let mut directory = directory_that_writes_during_the_bundle_fetch(&mut bob, move || {
        other
            .profile
            .accept_contact(&bob_id, &bob_doc, &revoking)
            .unwrap();
    });

    let refused = send_through(&alice, &mut directory, &bob, b"first send").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(alice.session_row_count(), 0, "no row under the revoked key");
    let held = alice.profile.contact(&bob.account_id()).unwrap().unwrap();
    assert!(
        held.device_list()
            .active_device(bob.account.device_id())
            .is_none(),
        "the contact keeps the revocation the other handle stored"
    );
    // The retry asks nothing: the revocation is held.
    let requests = requests_of(&directory);
    let retried = send_through(&alice, &mut directory, &bob, b"first send").await;
    assert!(is_device_not_active(&retried), "{retried:?}");
    assert_eq!(requests_of(&directory), requests);
    assert_eq!(bundle_fetches_of(&directory), 1);
}

#[tokio::test]
async fn a_send_that_resolves_a_reuse_of_its_id_learns_the_revocation_and_sends_nothing() {
    let alice = party("alice", 3).await;
    let old_device = party("bob", 3).await;
    // The same account with another device key under the same id: the new
    // holder of the id the old key was revoked from.
    let mut new_device = party("bob", 3).await;
    assert_eq!(old_device.account_id(), new_device.account_id());
    let (old_key, new_key) = (key_of(&old_device), key_of(&new_device));
    assert!(old_key != new_key, "two devices, two keys");
    // Alice holds the contact with the old key active and no session row.
    learn(&alice, &old_device, &old_device.device_list).unwrap();
    assert_eq!(alice.session_row_count(), 0);
    let mut devices = DeviceSet::new();
    devices
        .add(old_device.account.device_id(), old_key)
        .unwrap();
    devices.revoke(&old_key).unwrap();
    devices
        .add(old_device.account.device_id(), new_key)
        .unwrap();
    let reuse = alices_list(&old_device, FIRST_VERSION + 1, &devices);
    serve_list(&mut new_device, reuse).await;
    // One account, one identity document: the node serves the one Alice holds.
    new_device
        .served
        .publish_record(
            RecordKind::IdentityDoc,
            old_device.identity_doc.clone(),
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();

    let refused = send(&alice, &mut new_device, b"kept for the old holder").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(
        bundle_fetches(&new_device.served),
        0,
        "the bundle of the new holder is not fetched for a send that refuses: no prekey is spent"
    );
    let held = alice
        .profile
        .contact(&old_device.account_id())
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            held.device_list().devices().status(&old_key),
            Some(DeviceStatus::Revoked(_))
        ),
        "the revocation the resolution taught is stored"
    );
    assert_eq!(
        held.device_list()
            .active_device(new_device.account.device_id()),
        Some(new_device.remote()),
        "the new holder of the id is stored"
    );
    assert_eq!(alice.session_row_count(), 0, "no row under either key");
    let next = send(&alice, &mut new_device, b"for the new holder").await;
    assert!(next.is_ok(), "a new call goes to the new holder: {next:?}");
    assert_eq!(
        rows_of_key(&alice, &new_device.account_id(), &new_key).len(),
        1
    );
}

#[tokio::test]
async fn an_unrelated_change_of_the_contact_makes_the_send_read_again_and_succeed() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    let other = OtherHandle::of(&alice, &bob);
    let (bob_id, bob_doc) = (bob.account_id(), bob.identity_doc.clone());
    let newer = alices_list(&bob, FIRST_VERSION + 1, &alices_devices(&bob));
    let rounds = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let rounds = Rc::clone(&rounds);
        move || {
            rounds.set(rounds.get() + 1);
            if rounds.get() == 1 {
                other
                    .profile
                    .accept_contact(&bob_id, &bob_doc, &newer)
                    .unwrap();
            }
        }
    });

    let second = send(&alice, &mut bob, b"second").await.unwrap();

    assert_eq!(rounds.get(), 2, "one lost round, one that won");
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"first");
    assert_eq!(open(&bob, &second).unwrap().as_slice(), b"second");
    assert_eq!(alice.row_for(&bob).unwrap()[0], SEND_READY);
}

#[tokio::test]
async fn a_send_that_loses_a_round_to_a_reuse_of_its_id_does_not_go_to_the_new_holder() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    let other = OtherHandle::of(&alice, &bob);
    let (bob_id, bob_doc) = (bob.account_id(), bob.identity_doc.clone());
    let (list, newcomer) = id_reuse_list(&bob, FIRST_VERSION + 1);
    let _hook = test_hook::set({
        let mut fired = false;
        move || {
            if !fired {
                fired = true;
                other
                    .profile
                    .accept_contact(&bob_id, &bob_doc, &list)
                    .unwrap();
            }
        }
    });
    let requests_before = requests_made(&bob.served);

    let refused = send(&alice, &mut bob, b"kept for the old holder").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(requests_made(&bob.served), requests_before, "no fetch");
    assert_eq!(
        rows_of_key(&alice, &bob.account_id(), &newcomer),
        Vec::<String>::new(),
        "no session with the new holder"
    );
    assert!(alice.row_for(&bob).is_none(), "the row is gone");
}

// What a send does with the lists a node serves before it asks for a bundle
// (ADR 0011 section 2.6, merge list, points 6.1 and 6.2; PS-921). The count of
// `FetchBundle` requests is the proof that no one-time prekey was handed out:
// the double hands one only on that request.

/// The `DeviceList` bytes the profile of `owner` holds for `of`.
fn stored_list(owner: &Party, of: &Party) -> Vec<u8> {
    super::confirmation::held_list_bytes(owner, of)
}

/// `bytes` with the last signature byte changed: the same record with a
/// signature that does not verify. The record ends with its format field (a
/// tag byte and a one-byte value), so that byte is the third from the end.
fn corrupted(bytes: &[u8]) -> Vec<u8> {
    let mut corrupted = bytes.to_vec();
    let last_signature_byte = corrupted.len() - 3;
    corrupted[last_signature_byte] ^= 1;
    corrupted
}

/// Alice holds version 3 of Bob's list, which lists his key, and Bob's key has
/// no session row, so the next send resolves the device.
fn alice_holding_a_third_version(alice: &Party, bob: &Party) -> Vec<u8> {
    let held = alices_list(bob, FIRST_VERSION + 2, &alices_devices(bob));
    learn(alice, bob, &held).unwrap();
    held
}

fn bob_key_is_revoked_for(owner: &Party, bob: &Party) -> bool {
    let held = owner.profile.contact(&bob.account_id()).unwrap().unwrap();
    matches!(
        held.device_list().devices().status(&key_of(bob)),
        Some(DeviceStatus::Revoked(_))
    )
}

#[tokio::test]
async fn a_device_list_below_the_held_version_from_another_node_revokes_the_device() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let held = alice_holding_a_third_version(&alice, &bob);
    // An empty row, which the import refuses, stands for the row a revoked key
    // would leave.
    plant(&alice, &row_name_of(&bob), b"");
    let lower = revoking_list(&bob, FIRST_VERSION + 1);
    serve_list(&mut bob, lower).await;

    let refused = send(&alice, &mut bob, b"kept for the revoked key").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(bundle_fetches(&bob.served), 0, "no bundle, no prekey spent");
    assert!(
        bob_key_is_revoked_for(&alice, &bob),
        "the revocation is stored"
    );
    assert_eq!(stored_list(&alice, &bob), held, "the newest list stays");
    assert_eq!(
        rows_of_key(&alice, &bob.account_id(), &key_of(&bob)),
        Vec::<String>::new(),
        "the rows of the revoked key went with the list that taught it"
    );
}

#[tokio::test]
async fn the_same_send_without_a_revocation_fetches_one_bundle_and_seals() {
    // Positive control of the test above: a double that has a bundle and a lower
    // list that revokes nothing.
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    alice_holding_a_third_version(&alice, &bob);
    let lower = alices_list(&bob, FIRST_VERSION + 1, &alices_devices(&bob));
    serve_list(&mut bob, lower).await;

    let sent = send(&alice, &mut bob, b"goes out").await;

    assert!(sent.is_ok(), "{sent:?}");
    assert_eq!(bundle_fetches(&bob.served), 1);
}

#[tokio::test]
async fn a_send_that_fetches_a_newer_list_revoking_its_device_stores_it_and_fetches_no_bundle() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    learn(&alice, &bob, &bob.device_list).unwrap();
    plant(&alice, &row_name_of(&bob), b"");
    let newer = revoking_list(&bob, FIRST_VERSION + 1);
    serve_list(&mut bob, newer.clone()).await;

    let refused = send(&alice, &mut bob, b"kept for the revoked key").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(bundle_fetches(&bob.served), 0, "no bundle, no prekey spent");
    assert!(bob_key_is_revoked_for(&alice, &bob));
    assert_eq!(stored_list(&alice, &bob), newer, "the newer list is stored");
    assert_eq!(
        rows_of_key(&alice, &bob.account_id(), &key_of(&bob)),
        Vec::<String>::new(),
        "its rows are 0"
    );
}

/// A send of Alice to Bob's key, which her contact holds active in version 3
/// and has no session row for. Between the read of the contact and the decision
/// on the answer another handle learns, from a lower list, that the key is
/// revoked; `served` is what the node answers. The device must be taken from the
/// **stored** contact (the fold re-reads it), not from the served list, which
/// shows the key active.
async fn send_while_another_handle_revokes_the_key(
    served: impl FnOnce(&Party, &[u8]) -> Vec<u8>,
) -> (Party, Party, Vec<u8>, usize, Result<Vec<u8>, SdkError>) {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let held = alice_holding_a_third_version(&alice, &bob);
    let answer = served(&bob, &held);
    serve_list(&mut bob, answer.clone()).await;
    let other = OtherHandle::of(&alice, &bob);
    let (bob_id, bob_doc) = (bob.account_id(), bob.identity_doc.clone());
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    let mut directory = directory_that_writes_during_the_list_fetch(&mut bob, move || {
        other
            .profile
            .accept_contact(&bob_id, &bob_doc, &revoking)
            .unwrap();
    });

    let refused = send_through(&alice, &mut directory, &bob, b"kept for the revoked key").await;

    let bundles = bundle_fetches_of(&directory);
    (alice, bob, answer, bundles, refused)
}

#[tokio::test]
async fn a_send_takes_the_device_from_the_stored_contact_when_the_node_serves_the_held_list_again()
{
    let (alice, bob, answer, bundles, refused) =
        send_while_another_handle_revokes_the_key(|_, held| held.to_vec()).await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(bundles, 0, "no bundle, no prekey spent");
    assert!(bob_key_is_revoked_for(&alice, &bob), "still revoked");
    assert_eq!(stored_list(&alice, &bob), answer, "the held list stays");
}

#[tokio::test]
async fn a_send_takes_the_device_from_the_stored_contact_when_a_newer_list_omits_the_revocation() {
    // Version 4 lists the key active and does not carry the tombstone; the join
    // with the held revocations keeps the key revoked.
    let (alice, bob, newer, bundles, refused) =
        send_while_another_handle_revokes_the_key(|bob, _| {
            alices_list(bob, FIRST_VERSION + 3, &alices_devices(bob))
        })
        .await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert_eq!(bundles, 0, "no bundle, no prekey spent");
    assert!(bob_key_is_revoked_for(&alice, &bob), "still revoked");
    assert_eq!(stored_list(&alice, &bob), newer, "the newer list is stored");
}

#[tokio::test]
async fn an_answer_that_teaches_nothing_goes_on_from_the_held_list_and_stores_nothing() {
    for answer in ["identical", "lower", "unsigned fork"] {
        let alice = party("alice", 3).await;
        let mut bob = party("bob", 3).await;
        let held = alice_holding_a_third_version(&alice, &bob);
        let served = match answer {
            "identical" => held.clone(),
            "lower" => alices_list(&bob, FIRST_VERSION + 1, &alices_devices(&bob)),
            _ => corrupted(&alices_list(&bob, FIRST_VERSION + 2, &alices_devices(&bob))),
        };
        serve_list(&mut bob, served).await;

        let sent = send(&alice, &mut bob, b"goes on").await;

        assert!(sent.is_ok(), "{answer}: {sent:?}");
        assert_eq!(bundle_fetches(&bob.served), 1, "{answer}");
        assert_eq!(stored_list(&alice, &bob), held, "{answer}: nothing stored");
    }
}

#[tokio::test]
async fn a_newer_list_with_a_broken_signature_is_refused_with_no_bundle_and_nothing_stored() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let held = alice_holding_a_third_version(&alice, &bob);
    let forged = corrupted(&alices_list(&bob, FIRST_VERSION + 3, &alices_devices(&bob)));
    serve_list(&mut bob, forged).await;

    let refused = send(&alice, &mut bob, b"refused").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerRecord(
                pigeon_crypto::error::RecordError::InvalidSignature
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(bundle_fetches(&bob.served), 0);
    assert_eq!(stored_list(&alice, &bob), held);
}

#[tokio::test]
async fn a_fork_that_teaches_is_stored_and_the_send_fails_closed_with_no_bundle() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let held = alice_holding_a_third_version(&alice, &bob);
    // Another owner device published the held version too, and revoked a key
    // the contact has never seen.
    let mut devices = alices_devices(&bob);
    let other = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    devices
        .add(pigeon_crypto::device::DeviceId::new(2).unwrap(), other)
        .unwrap();
    devices.revoke(&other).unwrap();
    let fork = alices_list(&bob, FIRST_VERSION + 2, &devices);
    serve_list(&mut bob, fork).await;

    let refused = send(&alice, &mut bob, b"refused").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerEquivocation {
                kind: RecordKind::DeviceList
            })
        ),
        "{refused:?}"
    );
    assert_eq!(bundle_fetches(&bob.served), 0);
    let contact = alice.profile.contact(&bob.account_id()).unwrap().unwrap();
    assert!(matches!(
        contact.device_list().devices().status(&other),
        Some(DeviceStatus::Revoked(_))
    ));
    assert_eq!(stored_list(&alice, &bob), held, "the held list stays");
    assert_eq!(alice.session_row_count(), 0);
}

#[tokio::test]
async fn a_refused_identity_doc_does_not_stop_its_list_on_a_send() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    // Alice holds version 2 of Bob's identity doc and his version 3 list.
    let identity = bob.account.identity().unwrap();
    let identity_pq = bob.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let doc_two = signer
        .identity_doc(
            FIRST_VERSION + 1,
            network_ids(&[b"public".to_vec()]).unwrap(),
            None,
        )
        .unwrap();
    let held_list = alices_list(&bob, FIRST_VERSION + 2, &alices_devices(&bob));
    alice
        .profile
        .accept_contact(&bob.account_id(), &doc_two, &held_list)
        .unwrap();
    // The node serves the older doc of version 1 with a newer list that revokes
    // the key.
    let newer = revoking_list(&bob, FIRST_VERSION + 3);
    serve_list(&mut bob, newer.clone()).await;

    let refused = send(&alice, &mut bob, b"refused").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerRecord(
                pigeon_crypto::error::RecordError::NotNewer {
                    received: 1,
                    known: 2
                }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(bundle_fetches(&bob.served), 0);
    assert!(
        bob_key_is_revoked_for(&alice, &bob),
        "the list was stored first"
    );
    assert_eq!(stored_list(&alice, &bob), newer);
}

/// Case D1 of the notice of a removed contact device (PS-922): the revocation
/// of one device of a contact raises a notice and leaves the send to the
/// contact's other active device working, with the same session.
#[tokio::test]
async fn a_learned_revocation_of_another_device_leaves_the_send_to_this_device_working() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    let removed_key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let removed_id = DeviceId::new(bob.account.device_id().get() % 100 + 1).unwrap();
    let mut devices = alices_devices(&bob);
    devices.add(removed_id, removed_key).unwrap();
    devices.revoke(&removed_key).unwrap();
    let list = alices_list(&bob, FIRST_VERSION + 1, &devices);

    learn(&alice, &bob, &list).unwrap();
    let second = send(&alice, &mut bob, b"second").await;

    let notices = alice.profile.pending_contact_device_notices().unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].account_id(), &bob.account_id());
    assert_eq!(notices[0].device_id(), removed_id);
    assert_eq!(notices[0].key().serialize(), removed_key.serialize());
    let second = second.unwrap();
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"first");
    assert_eq!(open(&bob, &second).unwrap().as_slice(), b"second");
    assert_eq!(alice.row_for(&bob).unwrap()[0], SEND_READY);
}
