// SPDX-License-Identifier: AGPL-3.0-only
//! PS-502: a write grant rides in the payload envelope of a device-bound
//! message (ADR 0021 section 2.5), beside a text or alone, through real
//! libsignal sessions. The writer builds it inside a `SecretPayload`; the reader
//! hands the text out as the plaintext and holds the grant apart with the
//! provenance of the record it was opened on. Whether a grant may be stored is
//! the SDK's decision; here the core part is proven: what is read, what is
//! held apart, what a grant-only message weighs. Real sessions, real signed
//! records, real write keys; no doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_core::{
    outbound::OutboundConversation,
    padding::{PADDED_PLAINTEXT_BYTES, RATCHET_HEADER_BYTES},
    payload::{OutgoingPayload, SizeClass},
};
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice,
    mailbox_write_key::MailboxWriteKey,
    session::{
        Session,
        provenance::SessionProvenance,
        record::{SessionRecordAddress, SessionRecordStore},
    },
    write_grant::WriteGrant,
};
use pigeon_proto::{identity_records::NetworkId, mailbox::MailboxId};

use crate::support::{
    self, ALICE_SEED, BOB_SEED, Peer, TEXT_ENVELOPE_OVERHEAD, clock, open_first, peer, start,
};

/// A grant of a fresh write key for `mailbox` in the network `public` at
/// registration version 1.
fn grant_of(mailbox: u8) -> WriteGrant {
    WriteGrant::new(
        NetworkId::new(b"public".to_vec()).unwrap(),
        MailboxId::new([mailbox; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        1,
    )
}

/// The session of `device` stored in `sessions`, imported again the way a send
/// after a restart reads it.
fn stored_session(
    owner: &Peer,
    sessions: &support::MemorySessions,
    device: &RemoteDevice,
) -> Session {
    let record = sessions
        .read_record(&SessionRecordAddress::of(device).unwrap())
        .unwrap()
        .expect("a record was stored");
    Session::import_record(
        &owner.account.identity().unwrap(),
        owner.account.device_id(),
        owner.account.registration_id(),
        device,
        record,
        clock(),
    )
    .unwrap()
}

/// Alice and Bob after Alice's first message and Bob's confirmed reply: both
/// sides hold a `0x02` record and Alice's next message is a ratchet message.
/// Returns the peers, their inboxes and Alice's conversation resumed from her
/// stored record.
fn send_ready_both_ways() -> (
    Peer,
    Peer,
    support::TestInbox,
    support::TestInbox,
    OutboundConversation,
) {
    let mut alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let mut at_alice = alice.inbox();
    let mut at_bob = bob.inbox();
    let mut conversation = start(&alice.account, &bob);
    let first = alice.seal(&mut conversation, b"hello bob");
    conversation.commit(&mut at_alice.sessions).unwrap();
    open_first(&bob, &mut at_bob, &first, None).unwrap();

    let mut reply = OutboundConversation::resume(
        &bob.account,
        stored_session(&bob, &at_bob.sessions, &alice.remote),
    )
    .unwrap();
    // Rule R3, played by the test: the entry of Alice's device is the one a
    // fetched list gives.
    reply.confirm_send_ready(&alice.remote).unwrap();
    let answer = bob.seal(&mut reply, b"hello alice");
    reply.commit(&mut at_bob.sessions).unwrap();
    at_alice
        .open_established(&alice, &answer, &bob.remote)
        .unwrap();

    let resumed = OutboundConversation::resume(
        &alice.account,
        stored_session(&alice, &at_alice.sessions, &bob.remote),
    )
    .unwrap();
    (alice, bob, at_alice, at_bob, resumed)
}

#[test]
fn a_grant_in_a_first_message_is_held_apart_with_the_provenance_0x01() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let mut at_bob = bob.inbox();
    let grant = grant_of(1);
    let mut conversation = start(&alice.account, &bob);
    let first = conversation
        .seal_from_device(
            &OutgoingPayload::text(b"hello").with_grant(&grant),
            SizeClass::MailboxPut,
            &alice.sending(),
        )
        .unwrap();

    let mut opened = open_first(&bob, &mut at_bob, &first, None).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"hello");
    assert!(!opened.is_control());
    // An empty record binds to `0x01`: the SDK drops this grant (R2).
    assert_eq!(
        opened.provenance(),
        Some(SessionProvenance::BoundNotConfirmed)
    );
    let received = opened.take_write_grant().expect("the grant was read");
    assert_eq!(received.mailbox_id(), &MailboxId::new([1; 32]));
    assert!(opened.take_write_grant().is_none(), "taken once");
}

#[test]
fn a_grant_beside_a_text_on_a_send_ready_session_leaves_the_plaintext_the_text_alone() {
    let (alice, bob, _at_alice, mut at_bob, mut conversation) = send_ready_both_ways();
    let grant = grant_of(2);

    let sealed = conversation
        .seal_from_device(
            &OutgoingPayload::text(b"with a grant").with_grant(&grant),
            SizeClass::MailboxPut,
            &alice.sending(),
        )
        .unwrap();
    let mut opened = at_bob
        .open_established(&bob, &sealed, &alice.remote)
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"with a grant");
    assert_eq!(opened.provenance(), Some(SessionProvenance::SendReady));
    let received = opened.take_write_grant().expect("the grant was read");
    assert_eq!(received.registration_version(), 1);
    assert_eq!(received.mailbox_id(), &MailboxId::new([2; 32]));
}

#[test]
fn a_grant_only_message_opens_as_a_control_message_with_no_text() {
    let (alice, bob, _at_alice, mut at_bob, mut conversation) = send_ready_both_ways();
    let grant = grant_of(3);

    let sealed = conversation
        .seal_from_device(
            &OutgoingPayload::grant_only(&grant),
            SizeClass::MailboxPut,
            &alice.sending(),
        )
        .unwrap();
    let mut opened = at_bob
        .open_established(&bob, &sealed, &alice.remote)
        .unwrap();

    assert!(opened.is_control());
    assert!(opened.plaintext.is_empty());
    assert!(opened.take_write_grant().is_some());
}

#[test]
fn a_grant_only_payload_pads_to_the_1024_byte_size() {
    let (alice, _bob, _at_alice, _at_bob, mut conversation) = send_ready_both_ways();
    let grant = grant_of(4);
    let mut seal = |payload: &OutgoingPayload<'_>| {
        conversation
            .seal_from_device(payload, SizeClass::MailboxPut, &alice.sending())
            .unwrap()
    };
    // The largest text of the 1024-byte size, and one byte more.
    let largest = PADDED_PLAINTEXT_BYTES[0] - RATCHET_HEADER_BYTES - TEXT_ENVELOPE_OVERHEAD;

    let grant_only = seal(&OutgoingPayload::grant_only(&grant));
    let short_text = seal(&OutgoingPayload::text(b"x"));
    let at_the_edge = seal(&OutgoingPayload::text(&vec![b'x'; largest]));
    let one_more = seal(&OutgoingPayload::text(&vec![b'x'; largest + 1]));

    // A blob's length is set by its padded size alone: the grant-only message
    // weighs what any message of the 1024-byte size weighs, and the control
    // shows that the next size is longer.
    assert_eq!(grant_only.len(), short_text.len());
    assert_eq!(grant_only.len(), at_the_edge.len());
    assert!(one_more.len() > grant_only.len());
}
