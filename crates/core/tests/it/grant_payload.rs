// SPDX-License-Identifier: AGPL-3.0-only
//! A write grant rides in the payload envelope of a device-bound message (ADR
//! 0021 section 2.5), beside a text or alone, through real libsignal sessions.
//! The writer builds it inside a `SecretPayload`; the reader hands the text out
//! as the plaintext and holds the grant apart with the provenance of the record
//! it was opened on. Whether a grant may be stored is the SDK's decision; here
//! the core part is proven: what is read, what is held apart, what a grant-only
//! message weighs. Real sessions, real signed records, real write keys; no
//! doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_core::{
    envelope::ENVELOPE_HEADER_BYTES,
    error::CoreError,
    outbound::OutboundConversation,
    padding::{
        BUCKET_BYTES, PADDED_PLAINTEXT_BYTES, RATCHET_HEADER_BYTES, SESSION_START_PADDED_BYTES,
    },
    payload::{BlobSource, OutgoingPayload, SizeClass},
};
use pigeon_crypto::{
    mailbox_write_key::MailboxWriteKey,
    session::{
        Session,
        peer::SessionPeer,
        provenance::SessionProvenance,
        record::{SessionRecordAddress, SessionRecordStore},
    },
    write_grant::WriteGrant,
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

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

/// The session of `peer` stored in `sessions`, imported again the way a send
/// after a restart reads it.
fn stored_session(owner: &Peer, sessions: &support::MemorySessions, peer: &SessionPeer) -> Session {
    let record = sessions
        .read_record(&SessionRecordAddress::of(peer.device()).unwrap())
        .unwrap()
        .expect("a record was stored");
    Session::import_record(
        &owner.account.identity().unwrap(),
        owner.account.keys().unwrap(),
        owner.account.device_id(),
        owner.account.registration_id(),
        peer,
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
        stored_session(&bob, &at_bob.sessions, &alice.remote_with_keys),
    )
    .unwrap();
    // Rule R3, played by the test: the entry of Alice's device is the one a
    // fetched list gives.
    reply.confirm_send_ready(&alice.remote_with_keys).unwrap();
    let answer = bob.seal(&mut reply, b"hello alice");
    reply.commit(&mut at_bob.sessions).unwrap();
    at_alice
        .open_established(&alice, &answer, &bob.remote_with_keys)
        .unwrap();

    let resumed = OutboundConversation::resume(
        &alice.account,
        stored_session(&alice, &at_alice.sessions, &bob.remote_with_keys),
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
            &OutgoingPayload::text(b"hello", &support::TEST_MESSAGE_ID, support::TEST_SENT_MS)
                .with_grant(&grant),
            SizeClass::MailboxPut,
            &alice.sending(),
        )
        .unwrap();

    let mut opened = open_first(&bob, &mut at_bob, &first, None).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"hello");
    assert!(!opened.is_control());
    // An empty record binds to `0x01`: the SDK drops this grant (R2).
    assert_eq!(opened.provenance(), SessionProvenance::BoundNotConfirmed);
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
            &OutgoingPayload::text(
                b"with a grant",
                &support::TEST_MESSAGE_ID,
                support::TEST_SENT_MS,
            )
            .with_grant(&grant),
            SizeClass::MailboxPut,
            &alice.sending(),
        )
        .unwrap();
    let mut opened = at_bob
        .open_established(&bob, &sealed, &alice.remote_with_keys)
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"with a grant");
    assert_eq!(opened.provenance(), SessionProvenance::SendReady);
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
        .open_established(&bob, &sealed, &alice.remote_with_keys)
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
    let short_text = seal(&OutgoingPayload::text(
        b"x",
        &support::TEST_MESSAGE_ID,
        support::TEST_SENT_MS,
    ));
    let at_the_edge = seal(&OutgoingPayload::text(
        &vec![b'x'; largest],
        &support::TEST_MESSAGE_ID,
        support::TEST_SENT_MS,
    ));
    let one_more = seal(&OutgoingPayload::text(
        &vec![b'x'; largest + 1],
        &support::TEST_MESSAGE_ID,
        support::TEST_SENT_MS,
    ));

    // A blob's length is set by its padded size alone: the grant-only message
    // weighs what any message of the 1024-byte size weighs, and the control
    // shows that the next size is longer.
    assert_eq!(grant_only.len(), short_text.len());
    assert_eq!(grant_only.len(), at_the_edge.len());
    assert!(one_more.len() > grant_only.len());
}

// Padding of intro blobs (spec section 4.5.8; ADR 0021 section 2.7): a plain
// ratchet message through an intro queue is padded to at least the 16 KiB
// bucket, and each source reads exactly its own form.

/// Alice's next two messages, sealed for the intro queue and for the mailbox,
/// and Bob's inbox to open them.
fn one_intro_and_one_mailbox_message() -> (Peer, support::TestInbox, Peer, Vec<u8>, Vec<u8>) {
    let (alice, bob, _at_alice, at_bob, mut conversation) = send_ready_both_ways();
    let sending = alice.sending();
    let intro = conversation
        .seal_from_device(
            &OutgoingPayload::text(
                b"fallback",
                &support::TEST_MESSAGE_ID,
                support::TEST_SENT_MS,
            ),
            SizeClass::IntroQueue,
            &sending,
        )
        .unwrap();
    let mailbox = conversation
        .seal_from_device(
            &OutgoingPayload::text(b"plain", &support::TEST_MESSAGE_ID, support::TEST_SENT_MS),
            SizeClass::MailboxPut,
            &sending,
        )
        .unwrap();
    (alice, at_bob, bob, intro, mailbox)
}

#[test]
fn a_fallback_ratchet_intro_plaintext_is_at_least_the_16_kib_bucket() {
    let (alice, mut at_bob, bob, intro, mailbox) = one_intro_and_one_mailbox_message();

    let opened = at_bob
        .open_established_from(
            &bob,
            &intro,
            &alice.remote_with_keys,
            BlobSource::IntroQueue,
        )
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"fallback");
    // The padded plaintext of the intro class is the 13 KiB size of the 16 KiB
    // bucket; the same kind of message for the mailbox is the 1 KiB size.
    assert!(intro.len() > 13 * 1024, "{}", intro.len());
    assert!(mailbox.len() < 2 * 1024, "{}", mailbox.len());
}

#[test]
fn an_intro_floored_ratchet_plaintext_from_the_mailbox_is_refused() {
    let (alice, mut at_bob, bob, intro, _mailbox) = one_intro_and_one_mailbox_message();

    let refused =
        at_bob.open_established_from(&bob, &intro, &alice.remote_with_keys, BlobSource::Mailbox);

    assert!(matches!(refused, Err(CoreError::Padding(_))));
    // Nothing was stored: the same blob opens from the source it belongs to.
    assert!(
        at_bob
            .open_established_from(
                &bob,
                &intro,
                &alice.remote_with_keys,
                BlobSource::IntroQueue
            )
            .is_ok()
    );
}

#[test]
fn a_plain_ratchet_plaintext_from_the_intro_queue_is_refused() {
    let (alice, mut at_bob, bob, intro, mailbox) = one_intro_and_one_mailbox_message();
    at_bob
        .open_established_from(
            &bob,
            &intro,
            &alice.remote_with_keys,
            BlobSource::IntroQueue,
        )
        .unwrap();

    let refused = at_bob.open_established_from(
        &bob,
        &mailbox,
        &alice.remote_with_keys,
        BlobSource::IntroQueue,
    );

    assert!(matches!(refused, Err(CoreError::Padding(_))));
    assert!(
        at_bob
            .open_established_from(&bob, &mailbox, &alice.remote_with_keys, BlobSource::Mailbox)
            .is_ok()
    );
}

// The size gap between a first message and a fallback ratchet message in the
// intro queue (ADR 0021 section 4, residual "The type of an intro blob"). The
// custodian node sees the type tag of the ciphertext in clear, so the size gap
// between the two types tells it nothing it cannot read.

/// The type tag of the ciphertext of `blob`, the byte right after the envelope
/// header (`pigeon-crypto` framing: 2 for a ratchet message, 3 for a first one).
fn type_tag(blob: &[u8]) -> u8 {
    blob[ENVELOPE_HEADER_BYTES]
}

#[test]
fn the_intro_custodian_reads_the_message_type_in_clear_so_the_fallback_size_gap_adds_nothing() {
    let (_alice, _at_bob, _bob, fallback, _mailbox) = one_intro_and_one_mailbox_message();
    assert_eq!(type_tag(&fallback), 2, "a ratchet message");
    assert!(
        fallback.len() > BUCKET_BYTES[0] && fallback.len() <= BUCKET_BYTES[1],
        "the fallback is in the 16 KiB bucket: {}",
        fallback.len()
    );
    // A first message with and without a one-time prekey (real libsignal in
    // both): the two lengths a sender's first intro blob can have.
    for with_one_time_prekey in [true, false] {
        let alice = peer(ALICE_SEED, false);
        let bob = peer(BOB_SEED, with_one_time_prekey);
        let first = alice.first_message_to(&bob, b"hello");
        assert_eq!(type_tag(&first), 3, "a first message");
        assert!(
            first.len() > BUCKET_BYTES[0] && first.len() <= BUCKET_BYTES[1],
            "the first message is in the 16 KiB bucket: {}",
            first.len()
        );

        let gap = first.len().abs_diff(fallback.len());

        println!(
            "one-time prekey {with_one_time_prekey}: first message {} bytes, fallback {} bytes, gap {gap} bytes",
            first.len(),
            fallback.len()
        );
        assert!(gap > 0, "the two types do differ in length");
        // The gap is smaller than the room the 16 KiB bucket leaves above the
        // padded plaintext of a first message: no more than the headroom, which
        // both types share, so it identifies no more than the tag already does.
        assert!(
            gap < BUCKET_BYTES[1] - SESSION_START_PADDED_BYTES,
            "gap {gap}"
        );
    }
}
