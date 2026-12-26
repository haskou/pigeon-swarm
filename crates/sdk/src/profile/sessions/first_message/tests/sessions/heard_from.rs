// SPDX-License-Identifier: AGPL-3.0-only
//! Which messages leave the mark that a contact wrote (ADR 0011 section 2.6.7): only a text that is
//! stored in the chat. Real `SQLCipher` files, real libsignal sessions, real signed records; the
//! only double is the directory connection.

use pigeon_store::{
    heard_from,
    seen_messages::{shown_row_name, watermark_row_name},
};

use super::delivery_ack::{acknowledged_scene, queue_ack};
use super::seen_messages::{id, send_id, send_id_at};
use super::*;
use crate::test_network::SENT_MS;

/// Whether `owner` holds the mark that `peer` wrote.
fn marked(owner: &Party, peer: &Party) -> bool {
    heard_from::contains(&owner.profile.database, &peer.account_id()).unwrap()
}

#[tokio::test]
async fn no_refused_duplicate_or_unconfirmed_message_marks_its_sender() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let contact = bob
        .profile
        .accept_contact_crypto(&alice.account_id(), &alice.identity_doc, &alice.device_list)
        .unwrap();
    bob.profile
        .add_correspondent_crypto(&alice.account_id())
        .unwrap();

    let unconfirmed = send_id(&alice, &mut bob, b"hello", id(1)).await;
    let received = open(&bob, &unconfirmed).unwrap();
    assert!(matches!(*received, Received::Unconfirmed(_)));
    assert!(!marked(&bob, &alice), "no list was fetched in this open");

    bob.profile.note_lists_fetched_for_a_test(&contact);
    // The entry of a text shown before (`0x02`, the first-seen seconds, the sender time).
    let mut shown = vec![0x02];
    shown.extend_from_slice(&(SENT_MS / 1_000).to_be_bytes());
    shown.extend_from_slice(&SENT_MS.to_be_bytes());
    bob.plant_row_at(&shown_row_name(&alice.account_id(), &id(4)), &shown);
    let duplicate = send_id(&alice, &mut bob, b"hello", id(4)).await;
    let refused = open(&bob, &duplicate).err();
    assert!(
        matches!(refused, Some(ReceiveError::AlreadyShown)),
        "{refused:?}"
    );
    assert!(!marked(&bob, &alice));

    // The watermark of Alice covers the time of the next copy, and not of the one after it.
    let mut watermark = vec![0x01];
    watermark.extend_from_slice(&(SENT_MS + 5_000).to_be_bytes());
    bob.plant_row_at(&watermark_row_name(&alice.account_id()), &watermark);
    let old = send_id_at(&alice, &mut bob, b"hello again", id(2), SENT_MS).await;
    let refused = open(&bob, &old).err();
    assert!(
        matches!(refused, Some(ReceiveError::AtOrBelowWatermark)),
        "{refused:?}"
    );
    assert!(!marked(&bob, &alice));

    let accepted = send_id_at(&alice, &mut bob, b"stored", id(3), SENT_MS + 10_000).await;
    let received = open(&bob, &accepted).unwrap();
    assert!(matches!(*received, Received::Message(_, _, None)));
    assert!(marked(&bob, &alice), "the control: a stored text");
    assert!(!marked(&alice, &bob), "a sent text marks nobody");
}

#[tokio::test]
async fn no_control_message_marks_its_sender() {
    let (mut alice, bob, due, _) = acknowledged_scene().await;
    let address = queue_ack(&bob, &mut alice.served, due).await.unwrap();
    let copy = bob
        .profile
        .queue_head(&address, &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();

    let received = open(&alice, copy.blob()).unwrap();

    assert!(matches!(*received, Received::Control), "{received:?}");
    assert!(!marked(&alice, &bob));
}
