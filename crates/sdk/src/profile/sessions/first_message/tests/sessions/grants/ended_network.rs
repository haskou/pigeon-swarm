// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the use of a network and a new use of it, between two real devices: a message read
//! before the end is opened by nobody and is opened once after the new use, and a contact that held
//! the permission from before writes to the same mailbox with the new one.

use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_store::own_mailboxes::OwnMailbox;

use super::*;
use crate::{mailbox_vault::MailboxVault as _, profile::test_mailboxes::register_at_the_test_node};

/// The network of these tests.
fn of_both() -> crate::NetworkId {
    crate::NetworkId::from_proto(public())
}

fn end(owner: &Party) {
    owner.profile.end_network(&of_both(), false).unwrap();
}

fn use_again(owner: &Party) {
    let used = owner.profile.use_network_again(&of_both(), &SystemClock);
    assert_eq!(used.unwrap(), crate::NetworkUse::Again);
}

/// Bob reads `sealed` before the use of the network ends and opens it after the end, and again after
/// a new use began: neither changes a row. A new inbox opens it then, as `text`.
fn assert_opened_only_in_the_new_use(bob: &Party, sealed: &[u8], text: &[u8]) {
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    end(bob);
    let ended = bob.profile.rows_for_a_test();

    let refused = inbox.read(&bob.account, sealed);

    let refused = format!("{:?}", refused.err());
    assert!(refused.contains("NetworkNotInUse"), "{refused}");
    assert!(
        bob.profile.rows_for_a_test() == ended,
        "no step of the ratchet is stored"
    );
    use_again(bob);
    let used = bob.profile.rows_for_a_test();
    assert!(inbox.read(&bob.account, sealed).is_err());
    assert!(
        bob.profile.rows_for_a_test() == used,
        "the use from before stays over"
    );
    assert_eq!(open(bob, sealed).unwrap().as_slice(), text);
    assert!(open(bob, sealed).is_err(), "it is opened once");
}

#[tokio::test]
async fn a_first_message_read_before_the_end_is_opened_only_in_the_new_use() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();
    assert!(starts_session(&first));

    assert_opened_only_in_the_new_use(&bob, &first, b"hello bob");
}

#[tokio::test]
async fn a_message_of_a_stored_session_read_before_the_end_is_opened_only_in_the_new_use() {
    let (alice, mut bob, reply) = correspondents_after_a_reply().await;
    open(&alice, &reply).unwrap();
    let next = send(&alice, &mut bob, b"again").await.unwrap();
    assert!(!starts_session(&next));

    assert_opened_only_in_the_new_use(&bob, &next, b"again");
}

/// The mailbox and the registration version of the grant that `owner` holds from `sender`.
fn held_from(sender: &Party, owner: &Party) -> (MailboxId, Option<u64>) {
    let device = sender.remote();
    let grant = owner.profile.held_grant(&device, &public());
    let mailbox = *grant.unwrap().unwrap().mailbox_id();
    (mailbox, held_grant(owner, &device, b"public"))
}

fn mailbox_of(owner: &Party) -> OwnMailbox {
    owner.profile.load(&of_both()).unwrap().unwrap()
}

#[tokio::test]
async fn a_contact_with_the_permission_from_before_reaches_the_device_again() {
    let (mut alice, mut bob, reply) = correspondents_after_a_reply().await;
    open(&alice, &reply).unwrap();
    let next = send(&alice, &mut bob, b"with a grant").await.unwrap();
    open(&bob, &next).unwrap();
    let id = mailbox_of(&alice).mailbox_id();
    assert_eq!(held_from(&alice, &bob), (id, Some(1)));

    end(&alice);
    use_again(&alice);

    let waiting = alice.profile.pending_fanouts().unwrap().records;
    assert!(
        waiting
            .iter()
            .any(|record| record.account() == bob.account_id().as_bytes()),
        "the contact is to be told"
    );
    assert_eq!(mailbox_of(&alice).registration_version(), 2);
    register_at_the_test_node(&alice.profile, &public());
    let [(_, told)] = &accept_and_seal(&alice, &mut bob).await[..] else {
        panic!("Bob has one device");
    };
    let opened = open(&bob, told.as_ref().unwrap()).unwrap();
    assert!(matches!(*opened, Received::Control));
    assert_eq!(
        held_from(&alice, &bob),
        (id, Some(2)),
        "the same mailbox, the new permission"
    );
    let answer = send(&bob, &mut alice, b"to alice").await.unwrap();
    assert_eq!(open(&alice, &answer).unwrap().as_slice(), b"to alice");
    let answer = send(&alice, &mut bob, b"to bob").await.unwrap();
    assert_eq!(open(&bob, &answer).unwrap().as_slice(), b"to bob");
}
