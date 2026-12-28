// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device grant batch through real libsignal sessions (spec §3.8.11,
//! "Kind"): the writer builds it inside a `SecretPayload`, which leaves only
//! through a session, and the reader of the sibling device hands it out. The
//! round trip proves that the writer never builds what the reader refuses, and
//! that the kind rule lets an own device send nothing else. Real sessions, real
//! signed records, real write keys; no doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_core::{
    error::CoreError,
    payload::{OutgoingOwnGrant, OutgoingPayload, OwnGrantBatch, SizeClass},
};
use pigeon_crypto::{
    mailbox_write_key::MailboxWriteKey,
    write_grant::{GrantNode, WriteGrant},
};
use pigeon_proto::{
    identity_records::NetworkId, mailbox_id::MailboxId, payload_envelope::PayloadEnvelopeError,
};

use crate::support::{ALICE_SEED, BOB_SEED, Peer, Refused, open_first, peer, start};

/// A grant of a fresh write key for `mailbox` in `network` at registration
/// version `version`.
fn grant_of(network: &[u8], mailbox: u8, version: u64) -> WriteGrant {
    WriteGrant::new(
        NetworkId::new(network.to_vec()).unwrap(),
        MailboxId::new([mailbox; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        version,
        GrantNode::new(b"node-a").unwrap(),
    )
}

/// Seals a first message of `entries` from `sender` to `recipient`, an
/// own-device batch for the intro queue, and opens it at `recipient`.
fn send_batch(
    sender: &Peer,
    recipient: &mut Peer,
    grants: &[WriteGrant],
) -> Result<OwnGrantBatch, Refused> {
    let account_id = sender.account.account_id().unwrap();
    let key = sender.device_key.public_key().unwrap();
    let entries: Vec<OutgoingOwnGrant<'_>> = grants
        .iter()
        .map(|grant| OutgoingOwnGrant::new(&account_id, &key, grant))
        .collect();
    let mut conversation = start(&sender.account, recipient);
    let sealed = conversation
        .seal_from_device(
            &OutgoingPayload::own_grant_batch(&entries),
            SizeClass::IntroQueue,
            &sender.sending(),
        )
        .unwrap();
    let mut inbox = recipient.inbox();
    let mut opened = open_first(recipient, &mut inbox, &sealed, None)?;
    assert!(opened.is_control(), "a batch carries no text");
    assert!(opened.take_write_grant().is_none());
    Ok(opened.take_own_grant_batch().expect("the batch was read"))
}

#[test]
fn a_one_entry_batch_round_trips_through_a_session_and_names_its_sender() {
    let alice = peer(ALICE_SEED, false);
    let mut sibling = peer(ALICE_SEED, false);

    let batch = send_batch(&alice, &mut sibling, &[grant_of(b"public", 7, 3)]).unwrap();

    let [entry] = batch.entries() else {
        panic!("one entry expected");
    };
    assert_eq!(
        entry.account_id(),
        alice.account.account_id().unwrap().as_bytes()
    );
    assert_eq!(
        entry.device_key_hash(),
        &alice.device_key.public_key().unwrap().device_address_hash()
    );
    assert_eq!(entry.grant().network_id().as_bytes(), b"public");
    assert_eq!(entry.grant().mailbox_id(), &MailboxId::new([7; 32]));
    assert_eq!(entry.grant().registration_version(), 3);
}

/// The networks of the grants of a batch of `count` entries: ascending by their
/// bytes, of growing lengths (`a`, `ab`, ...), so the order is the one of the
/// reader and the encoded lengths differ.
fn networks(count: usize) -> Vec<Vec<u8>> {
    (1..=count).map(|length| vec![b'a'; length]).collect()
}

#[test]
fn the_writer_never_builds_what_the_reader_refuses_for_one_to_eight_entries() {
    let alice = peer(ALICE_SEED, false);

    for count in 1..=8_usize {
        let mut sibling = peer(ALICE_SEED, false);
        let grants: Vec<WriteGrant> = networks(count)
            .iter()
            .enumerate()
            .map(|(index, network)| grant_of(network, u8::try_from(index).unwrap(), 1))
            .collect();

        let batch = send_batch(&alice, &mut sibling, &grants).unwrap();

        assert_eq!(batch.entries().len(), count);
        for (entry, grant) in batch.entries().iter().zip(&grants) {
            assert_eq!(entry.grant().network_id(), grant.network_id());
            assert_eq!(entry.grant().mailbox_id(), grant.mailbox_id());
        }
    }
}

#[test]
fn a_batch_the_reader_would_refuse_is_not_written() {
    let alice = peer(ALICE_SEED, false);
    let sibling = peer(ALICE_SEED, false);
    let account_id = alice.account.account_id().unwrap();
    let key = alice.device_key.public_key().unwrap();
    let low = grant_of(b"a", 1, 1);
    let high = grant_of(b"b", 2, 1);
    let descending = [
        OutgoingOwnGrant::new(&account_id, &key, &high),
        OutgoingOwnGrant::new(&account_id, &key, &low),
    ];
    let equal = [
        OutgoingOwnGrant::new(&account_id, &key, &low),
        OutgoingOwnGrant::new(&account_id, &key, &low),
    ];
    let mut conversation = start(&alice.account, &sibling);

    let refused = conversation.seal_from_device(
        &OutgoingPayload::own_grant_batch(&descending),
        SizeClass::IntroQueue,
        &alice.sending(),
    );
    let repeated = conversation.seal_from_device(
        &OutgoingPayload::own_grant_batch(&equal),
        SizeClass::IntroQueue,
        &alice.sending(),
    );
    let empty = conversation.seal_from_device(
        &OutgoingPayload::own_grant_batch(&[]),
        SizeClass::IntroQueue,
        &alice.sending(),
    );

    assert_eq!(
        refused.err(),
        Some(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::GrantBatchNotAscending
        ))
    );
    assert_eq!(
        repeated.err(),
        Some(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::GrantBatchNotAscending
        )),
        "two entries for one sender and network"
    );
    assert_eq!(
        empty.err(),
        Some(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::GrantBatchEmpty
        ))
    );
}

#[test]
fn another_account_refuses_a_batch_and_an_own_device_refuses_a_text() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let mut sibling = peer(ALICE_SEED, false);

    let to_bob = send_batch(&alice, &mut bob, &[grant_of(b"public", 1, 1)]);
    let mut conversation = start(&alice.account, &sibling);
    let text = alice.seal(&mut conversation, b"hello me");
    let mut inbox = sibling.inbox();
    let to_sibling = open_first(&sibling, &mut inbox, &text, None);

    assert!(matches!(
        to_bob,
        Err(Refused::Core(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::GrantBatchFromAnotherAccount
        )))
    ));
    assert!(matches!(
        to_sibling,
        Err(Refused::Core(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::OwnPayloadNotGrantBatch
        )))
    ));
}
