// SPDX-License-Identifier: AGPL-3.0-only
//! The first send to a device after a profile opens (spec section 3.11.4, rule
//! R4, row "First send after a profile open"; ADR 0011 section 2.6 "Freshness
//! beyond R3"; finding S1 of SL-PS928; `device_send/first_send.rs`). Real
//! profiles (`SQLCipher` files, Argon2id), real libsignal sessions, real signed
//! records; the only double is the directory connection, which serves what a
//! node would, or fails the way a node that does not answer does, and counts what
//! is asked of it.
//!
//! The cases are the pins of the card:
//!
//! - a profile restored from a copy puts back rows a revocation deleted and an
//!   older list, and its first send fetches the list before it seals anything
//!   (every entry of the seal path);
//! - no answer seals nothing, and an answer that fails to verify is no answer;
//! - the set of fetched devices lives in memory: a second open asks again;
//! - the exposure that stays, with its bound, until the closers of ADR 0014
//!   section 2.9 land: a stale node, a seal that learns a newer list only at
//!   the next open, and a list that a recovery signed over a stale node;
//! - what the first send records as fetched, and what it never records
//!   (`mint_paths.rs`: a list that hands the id to another key, a fork, a list that
//!   verifies, a resolution);
//! - who a received message is from after an open (`receive_standing.rs`).

use std::{fs, path::PathBuf};

use pigeon_crypto::{error::DirectoryError, identity_records::device_list::DeviceStatus};
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};

use super::{
    confirmation::{alices_devices, alices_list, held_list_bytes, send_through, serve_list},
    grants::{grant_only, may_grant},
    revoked_support::{key_of, learn, revoking_list, rows_of_key},
    *,
};
use crate::{scripted::ScriptedNode, test_files};

mod mint_paths;
mod receive_standing;
mod stale_node_send;

/// Every file of the profile folder, as a copy of the profile (the same copy a
/// backup restore makes: `rolled_back_profile.rs`).
struct ProfileFiles(Vec<(PathBuf, Vec<u8>)>);

impl Party {
    /// A copy of the profile: every file of its folder, read between sends.
    fn copy_files(&self) -> ProfileFiles {
        let files = fs::read_dir(self.directory.path())
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect();
        ProfileFiles(files)
    }

    /// Closes the profile, puts `copy` back over the files and opens the profile
    /// again, the way a restored backup is used by the next run.
    fn put_back(self, copy: &ProfileFiles) -> Self {
        let Self {
            directory,
            seed,
            profile,
            account,
            identity_doc,
            device_list,
            served,
        } = self;
        drop(profile);
        for (path, bytes) in &copy.0 {
            test_files::write(path, bytes).unwrap();
        }
        let profile = Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &seed,
        )
        .unwrap();
        Self {
            directory,
            seed,
            profile,
            account,
            identity_doc,
            device_list,
            served,
        }
    }
}

/// How many `DeviceList` fetches the directory has seen.
fn list_fetches(directory: &DirectoryClient<MemoryDirectory>) -> usize {
    directory
        .node()
        .requests
        .iter()
        .filter(|request| {
            matches!(
                request,
                DirectoryRequest::FetchRecord {
                    kind: RecordKind::DeviceList,
                    ..
                }
            )
        })
        .count()
}

fn is_device_not_active<T>(result: &Result<T, SdkError>) -> bool {
    matches!(
        result,
        Err(SdkError::PeerBundle(DirectoryError::DeviceNotActive))
    )
}

/// What the directory was asked since `before`, as (lists, requests, bundles).
#[derive(Clone, Copy)]
struct Counts {
    lists: usize,
    requests: usize,
    bundles: usize,
}

impl Counts {
    fn of(directory: &DirectoryClient<MemoryDirectory>) -> Self {
        Self {
            lists: list_fetches(directory),
            requests: requests_made(directory),
            bundles: bundle_fetches(directory),
        }
    }

    /// Asserts that, since `self`, the directory saw exactly `lists` list
    /// fetches, no other request and no bundle fetch.
    fn assert_only_lists_since(self, directory: &DirectoryClient<MemoryDirectory>, lists: usize) {
        let now = Self::of(directory);
        assert_eq!(now.lists - self.lists, lists, "list fetches");
        assert_eq!(
            now.requests - self.requests,
            lists,
            "no identity doc, no bundle, nothing else was asked"
        );
        assert_eq!(
            now.bundles, self.bundles,
            "no bundle, no one-time prekey spent"
        );
    }
}

/// Alice sent to Bob (a `0x02` row, and she may grant her mailbox), copied her
/// profile, then learned that Bob's key is revoked (the revocation took the row,
/// PS-348), and put the copy back: the restored profile holds the older list and
/// the row. Bob's node serves the revoking list.
async fn restored_before_a_revocation() -> (Party, Party) {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    may_grant(&alice, &bob);
    send(&alice, &mut bob, b"before the copy").await.unwrap();
    let copy = alice.copy_files();
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    learn(&alice, &bob, &revoking).unwrap();
    assert!(alice.row_for(&bob).is_none(), "the revocation took the row");
    let alice = alice.put_back(&copy);
    assert_eq!(
        alice.row_for(&bob).unwrap()[0],
        SEND_READY,
        "the copy put the row back"
    );
    serve_list(&mut bob, revoking).await;
    (alice, bob)
}

/// The state the first send after the open must leave Alice in when the list
/// shows the key revoked: no row of the key, and no other row.
fn assert_nothing_stored_for_the_key(alice: &Party, bob: &Party) {
    assert_eq!(
        rows_of_key(alice, &bob.account_id(), &key_of(bob)),
        Vec::<String>::new(),
        "the rows of the revoked key went with the list that taught it"
    );
    assert_eq!(alice.session_row_count(), 0);
}

// What a restored profile does on its first send.

#[tokio::test]
async fn a_restored_profile_fetches_the_list_before_its_first_send_and_seals_nothing_for_a_revoked_key()
 {
    let (alice, mut bob) = restored_before_a_revocation().await;
    let before = Counts::of(&bob.served);

    let refused = send(&alice, &mut bob, b"to the revoked key").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    before.assert_only_lists_since(&bob.served, 1);
    assert_nothing_stored_for_the_key(&alice, &bob);
}

#[tokio::test]
async fn a_restored_profile_fetches_the_list_before_a_grant_only_message_and_seals_nothing_for_a_revoked_key()
 {
    let (alice, mut bob) = restored_before_a_revocation().await;
    let before = Counts::of(&bob.served);

    let refused = grant_only(&alice, &mut bob).await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    before.assert_only_lists_since(&bob.served, 1);
    assert_nothing_stored_for_the_key(&alice, &bob);
}

#[tokio::test]
async fn a_restored_profile_fetches_the_list_before_accepting_a_correspondent_and_seals_nothing_for_a_revoked_key()
 {
    let (alice, mut bob) = restored_before_a_revocation().await;
    let before = Counts::of(&bob.served);
    let handle = alice.profile.device_account().unwrap();
    let peer = bob.account_id();

    let sealed = alice
        .profile
        .accept_correspondent(
            &handle,
            &mut bob.served,
            &peer,
            &public(),
            SizeClass::MailboxPut,
            clock(),
        )
        .await
        .unwrap();

    assert_eq!(sealed.len(), 1, "the held list shows one active device");
    assert!(is_device_not_active(&sealed[0].1), "{:?}", sealed[0].1);
    before.assert_only_lists_since(&bob.served, 1);
    assert_nothing_stored_for_the_key(&alice, &bob);
}

// No answer seals nothing.

#[tokio::test]
async fn a_first_send_after_open_without_an_answer_seals_nothing_and_keeps_the_row() {
    let (alice, mut bob) = restored_before_a_revocation().await;
    let row_before = alice.row_for(&bob).unwrap();
    let list_before = held_list_bytes(&alice, &bob);
    let mut silent = DirectoryClient::new(ScriptedNode::answering(vec![]));
    let mut not_found =
        DirectoryClient::new(ScriptedNode::answering(vec![DirectoryResponse::error(
            ErrorCode::NotFound,
        )]));

    let no_answer = send_through(&alice, &mut silent, &bob, b"one").await;
    let nothing_held = send_through(&alice, &mut not_found, &bob, b"two").await;
    bob.served.node_mut().serve_altered_records = true;
    let unverifiable = send(&alice, &mut bob, b"three").await;

    assert!(
        matches!(no_answer, Err(SdkError::Transport(_))),
        "{no_answer:?}"
    );
    assert!(
        matches!(nothing_held, Err(SdkError::Transport(_))),
        "{nothing_held:?}"
    );
    assert!(
        matches!(unverifiable, Err(SdkError::PeerRecord(_))),
        "{unverifiable:?}"
    );
    assert_eq!(silent.node().requests.len(), 1, "one request, no bundle");
    assert_eq!(not_found.node().requests.len(), 1, "one request, no bundle");
    assert!(
        alice.row_for(&bob).unwrap() == row_before,
        "no answer left the row as it was"
    );
    assert_eq!(held_list_bytes(&alice, &bob), list_before);
    // A failed fetch added nothing to the set: the node that now answers is
    // asked, and its list revokes the key.
    bob.served.node_mut().serve_altered_records = false;
    let refused = send(&alice, &mut bob, b"four").await;
    assert!(is_device_not_active(&refused), "{refused:?}");
}

// The set lives in memory.

#[tokio::test]
async fn two_opens_make_two_list_fetches() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let mut carol = party("carol", 3).await;

    send(&alice, &mut bob, b"first to bob").await.unwrap();
    send(&alice, &mut bob, b"second to bob").await.unwrap();
    send(&alice, &mut carol, b"first to carol").await.unwrap();
    assert_eq!(
        list_fetches(&bob.served),
        1,
        "one open, two sends: one fetch"
    );
    assert_eq!(list_fetches(&carol.served), 1);

    alice.restart();
    send(&alice, &mut bob, b"third to bob").await.unwrap();
    send(&alice, &mut bob, b"fourth to bob").await.unwrap();
    assert_eq!(list_fetches(&bob.served), 2, "the second open asks again");
    assert_eq!(
        list_fetches(&carol.served),
        1,
        "a device Alice did not send to in this open is not asked"
    );
    send(&alice, &mut carol, b"second to carol").await.unwrap();
    assert_eq!(
        list_fetches(&carol.served),
        2,
        "each device is asked once per open"
    );
    assert_eq!(bundle_fetches(&bob.served), 1, "a row asks for no bundle");
}

#[tokio::test]
async fn a_bound_record_after_open_is_confirmed_by_the_one_fetch() {
    let (mut alice, mut bob) = bob_bound_alices_first_message().await;
    bob.restart();
    assert_eq!(bob.row_for(&alice).unwrap()[0], BOUND_NOT_CONFIRMED);
    let before = Counts::of(&alice.served);

    send(&bob, &mut alice, b"first reply").await.unwrap();

    before.assert_only_lists_since(&alice.served, 1);
    assert_eq!(bob.row_for(&alice).unwrap()[0], SEND_READY);
    // The record is `0x02` now, and the next open still asks once.
    bob.restart();
    let after_the_restart = Counts::of(&alice.served);
    send(&bob, &mut alice, b"second reply").await.unwrap();
    after_the_restart.assert_only_lists_since(&alice.served, 1);
}

#[tokio::test]
async fn a_first_send_whose_fetch_teaches_nothing_goes_on_from_the_held_list() {
    for answer in ["identical", "lower"] {
        let mut alice = party("alice", 3).await;
        let mut bob = party("bob", 3).await;
        send(&alice, &mut bob, b"first").await.unwrap();
        if answer == "lower" {
            let newer = alices_list(&bob, FIRST_VERSION + 1, &alices_devices(&bob));
            learn(&alice, &bob, &newer).unwrap();
        }
        alice.restart();
        let held = held_list_bytes(&alice, &bob);
        let before = Counts::of(&bob.served);

        let sent = send(&alice, &mut bob, b"goes on").await;
        let second = send(&alice, &mut bob, b"goes on again").await;

        assert!(sent.is_ok(), "{answer}: {sent:?}");
        assert!(second.is_ok(), "{answer}: {second:?}");
        before.assert_only_lists_since(&bob.served, 1);
        assert_eq!(
            held_list_bytes(&alice, &bob),
            held,
            "{answer}: nothing stored"
        );
    }
}

// The exposure that stays (ADR 0014 section 2.9, closed by PS-925).

#[tokio::test]
async fn a_direct_seal_learns_a_newer_list_only_at_the_next_open() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    serve_list(&mut bob, revoking).await;
    let before = Counts::of(&bob.served);

    let in_the_same_open = send(&alice, &mut bob, b"after the node learned").await;

    assert!(
        in_the_same_open.is_ok(),
        "the profile path asks once per open: {in_the_same_open:?}"
    );
    before.assert_only_lists_since(&bob.served, 0);
    alice.restart();
    let after_the_reopen = send(&alice, &mut bob, b"after the reopen").await;
    assert!(
        is_device_not_active(&after_the_reopen),
        "{after_the_reopen:?}"
    );
    before.assert_only_lists_since(&bob.served, 1);
    assert_nothing_stored_for_the_key(&alice, &bob);
}

// A list a recovery signed over a stale node (ADR 0014 section 2.9, PS-694).

/// A list of Bob's account at `version` with his key active and a recovered
/// device under id 2: what a recovery signs above a stale node that serves a
/// list without the device added since.
fn recovered_list(bob: &Party, version: u64) -> Vec<u8> {
    let mut devices = alices_devices(bob);
    let recovered_key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    devices
        .add(DeviceId::new(2).unwrap(), recovered_key)
        .unwrap();
    alices_list(bob, version, &devices)
}

fn key_is_revoked(contact: &StoredContact, bob: &Party) -> bool {
    matches!(
        contact.device_list().devices().status(&key_of(bob)),
        Some(DeviceStatus::Revoked(_))
    )
}

#[tokio::test]
async fn a_list_signed_over_a_stale_node_does_not_undo_a_revocation_a_contact_holds() {
    // The stale node served version 1; the recovery signed version 2 over it. A
    // contact that already holds the revocation at version 2 (a fork of the
    // recovered list) or at version 3 (older than the held one) refuses it.
    for held_version in [FIRST_VERSION + 1, FIRST_VERSION + 2] {
        let alice = party("alice", 3).await;
        let mut bob = party("bob", 3).await;
        send(&alice, &mut bob, b"first").await.unwrap();
        learn(&alice, &bob, &revoking_list(&bob, held_version)).unwrap();
        assert_eq!(alice.session_row_count(), 0, "the revocation took the row");
        let held = held_list_bytes(&alice, &bob);

        let refused = learn(&alice, &bob, &recovered_list(&bob, FIRST_VERSION + 1));

        assert!(
            matches!(
                refused,
                Err(SdkError::PeerRecord(_) | SdkError::PeerEquivocation { .. })
            ),
            "version {held_version}: {:?}",
            refused.as_ref().err()
        );
        let contact = alice.profile.contact(&bob.account_id()).unwrap().unwrap();
        assert!(key_is_revoked(&contact, &bob), "version {held_version}");
        assert_eq!(
            held_list_bytes(&alice, &bob),
            held,
            "version {held_version}"
        );
        assert_eq!(alice.session_row_count(), 0, "version {held_version}");
    }
}

#[tokio::test]
async fn a_recovered_list_above_the_held_version_joins_and_keeps_the_revocation() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    learn(&alice, &bob, &revoking_list(&bob, FIRST_VERSION + 1)).unwrap();

    let joined = learn(&alice, &bob, &recovered_list(&bob, FIRST_VERSION + 2)).unwrap();

    assert!(
        key_is_revoked(&joined, &bob),
        "the join keeps the tombstone"
    );
    assert!(
        joined
            .device_list()
            .active_device(DeviceId::new(2).unwrap())
            .is_some(),
        "the recovered device is listed"
    );
    assert_eq!(
        rows_of_key(&alice, &bob.account_id(), &key_of(&bob)),
        Vec::<String>::new(),
        "no row came back under the revoked key"
    );
}
