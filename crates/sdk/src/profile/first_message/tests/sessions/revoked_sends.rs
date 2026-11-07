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

use pigeon_crypto::{error::DirectoryError, identity_records::device_list::DeviceStatus};
use pigeon_net::directory::DirectoryResponse;

use super::{
    confirmation::{alices_devices, alices_list, send_through, serve_list},
    revoked_support::*,
    send_conflict::OtherHandle,
    *,
};
use crate::{
    error::TransportError, port::DirectoryNode, profile::device_send::test_hook,
    scripted::MemoryDirectory,
};

thread_local! {
    /// What runs when the next `FetchBundle` request reaches the node: another
    /// handle writing while the send awaits the bundle.
    static ON_FETCH_BUNDLE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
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
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        if matches!(request, DirectoryRequest::FetchBundle { .. })
            && let Some(hook) = ON_FETCH_BUNDLE.take()
        {
            hook();
        }
        self.0.request(request)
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
        .publish_record(RecordKind::IdentityDoc, old_device.identity_doc.clone())
        .await
        .unwrap();

    let refused = send(&alice, &mut new_device, b"kept for the old holder").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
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
