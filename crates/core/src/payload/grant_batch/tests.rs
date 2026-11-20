// SPDX-License-Identifier: AGPL-3.0-only
//! The reader of the own-device grant batch on hand-built bodies, the plan of
//! the writer and the kind rule on located envelopes. The writer's bytes leave
//! only through a session, so its round trip through real sessions is in
//! `tests/it/own_grant_batch.rs`.

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    mailbox_write_key::MailboxWriteKey,
    mothers,
    write_grant::{WriteGrant, WriteGrantError},
};
use pigeon_proto::{
    identity_records::NetworkId,
    mailbox_id::MailboxId,
    payload_envelope::{EnvelopeLayout, PayloadEnvelopeError},
};
use zeroize::ZeroizeOnDrop;

use super::{
    BATCH_VERSION, OutgoingOwnGrant, OwnGrantBatch, OwnGrantEntry, PayloadOrigin, planned_length,
};
use crate::error::CoreError;

/// The one-entry batch body of the frozen vector of `pigeon-proto` (row V21):
/// version 1, count 1, the account `0xAA` x 32, the key hash `0xBB` x 32, then
/// a grant record of the network `abc`.
const FROZEN_BODY: &str = concat!(
    "01",
    "0001",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "0103616263",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "0000000000000001",
);

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// A grant record as `pigeon_crypto::write_grant` lays it out, for `network`
/// and the mailbox `mailbox`, registration version 1.
fn record(network: &[u8], mailbox: u8) -> Vec<u8> {
    let mut bytes = vec![1, u8::try_from(network.len()).unwrap()];
    bytes.extend_from_slice(network);
    bytes.extend_from_slice(&[mailbox; 32]);
    bytes.extend_from_slice(&[0x5A; 32]);
    bytes.extend_from_slice(&1_u64.to_be_bytes());
    bytes
}

/// One entry of the wire: the sender halves, then the record.
fn entry(account: u8, hash: u8, record: &[u8]) -> Vec<u8> {
    let mut bytes = vec![account; 32];
    bytes.extend_from_slice(&[hash; 32]);
    bytes.extend_from_slice(record);
    bytes
}

/// A batch body with the given version and count bytes, then `entries`.
fn body(version: u8, count: u16, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![version];
    bytes.extend_from_slice(&count.to_be_bytes());
    for entry in entries {
        bytes.extend_from_slice(entry);
    }
    bytes
}

/// A well-formed batch body of `entries`.
fn batch_of(entries: &[Vec<u8>]) -> Vec<u8> {
    body(
        BATCH_VERSION,
        u16::try_from(entries.len()).unwrap(),
        entries,
    )
}

fn read(bytes: &[u8]) -> Result<OwnGrantBatch, CoreError> {
    OwnGrantBatch::read(bytes)
}

fn refusal(bytes: &[u8]) -> CoreError {
    match read(bytes) {
        Ok(_) => panic!("the batch was accepted"),
        Err(error) => error,
    }
}

fn refused_as(error: PayloadEnvelopeError) -> CoreError {
    CoreError::PayloadEnvelope(error)
}

#[test]
fn a_one_entry_batch_reads_as_the_frozen_vector() {
    let batch = read(&from_hex(FROZEN_BODY)).unwrap();

    let [only] = batch.entries() else {
        panic!("one entry expected");
    };
    assert_eq!(only.account_id(), &[0xAA; 32]);
    assert_eq!(only.device_key_hash(), &[0xBB; 32]);
    assert_eq!(only.grant().network_id().as_bytes(), b"abc");
    assert_eq!(only.grant().mailbox_id().as_bytes(), &[0x11; 32]);
    assert_eq!(only.grant().registration_version(), 1);
}

/// Checks that each `(name, bytes)` is refused with its error.
fn assert_refused(cases: Vec<(&str, Vec<u8>, CoreError)>) {
    for (name, bytes, expected) in cases {
        assert_eq!(refusal(&bytes), expected, "{name}");
    }
}

#[test]
fn the_reader_refuses_a_bad_version_and_a_bad_count() {
    let one = entry(1, 1, &record(b"abc", 1));
    let two = [
        entry(1, 1, &record(b"abc", 1)),
        entry(1, 1, &record(b"abd", 1)),
    ];

    assert_refused(vec![
        (
            "version 2",
            body(2, 1, std::slice::from_ref(&one)),
            refused_as(PayloadEnvelopeError::GrantBatchVersion),
        ),
        (
            "version 0",
            body(0, 1, std::slice::from_ref(&one)),
            refused_as(PayloadEnvelopeError::GrantBatchVersion),
        ),
        (
            "count 0",
            body(BATCH_VERSION, 0, &[]),
            refused_as(PayloadEnvelopeError::GrantBatchEmpty),
        ),
        (
            "count 0 with an entry",
            body(BATCH_VERSION, 0, std::slice::from_ref(&one)),
            refused_as(PayloadEnvelopeError::GrantBatchEmpty),
        ),
        (
            "count above the entries",
            body(BATCH_VERSION, 2, std::slice::from_ref(&one)),
            refused_as(PayloadEnvelopeError::GrantBatchTruncated),
        ),
        (
            "count below the entries",
            body(BATCH_VERSION, 1, &two),
            refused_as(PayloadEnvelopeError::GrantBatchTrailingBytes),
        ),
    ]);
}

#[test]
fn the_reader_refuses_a_batch_that_is_longer_or_shorter_than_its_entries() {
    let one = entry(1, 1, &record(b"abc", 1));
    let mut trailing = batch_of(std::slice::from_ref(&one));
    trailing.push(0);
    let mut cut_record = batch_of(std::slice::from_ref(&one));
    cut_record.pop();
    let mut cut_sender = batch_of(std::slice::from_ref(&one));
    cut_sender.truncate(3 + 40);

    assert_refused(vec![
        (
            "a trailing byte",
            trailing,
            refused_as(PayloadEnvelopeError::GrantBatchTrailingBytes),
        ),
        (
            "a header cut short",
            vec![BATCH_VERSION, 0],
            refused_as(PayloadEnvelopeError::GrantBatchTruncated),
        ),
        (
            "no bytes",
            Vec::new(),
            refused_as(PayloadEnvelopeError::GrantBatchTruncated),
        ),
        (
            "a sender cut short",
            cut_sender,
            refused_as(PayloadEnvelopeError::GrantBatchTruncated),
        ),
        (
            "a record cut short",
            cut_record,
            CoreError::WriteGrant(WriteGrantError::Truncated),
        ),
    ]);
}

#[test]
fn the_reader_refuses_equal_and_descending_entries_and_a_bad_grant_record() {
    let abc = record(b"abc", 1);
    let abd = record(b"abd", 1);
    let mut bad_record = abc.clone();
    bad_record[0] = 2;
    let not_ascending = refused_as(PayloadEnvelopeError::GrantBatchNotAscending);

    assert_refused(vec![
        (
            "equal entries",
            batch_of(&[entry(1, 1, &abc), entry(1, 1, &abc)]),
            not_ascending,
        ),
        (
            "descending networks",
            batch_of(&[entry(1, 1, &abd), entry(1, 1, &abc)]),
            not_ascending,
        ),
        (
            "descending key hashes",
            batch_of(&[entry(1, 2, &abc), entry(1, 1, &abd)]),
            not_ascending,
        ),
        (
            "descending accounts",
            batch_of(&[entry(2, 1, &abc), entry(1, 9, &abd)]),
            not_ascending,
        ),
        (
            "a bad grant record",
            batch_of(&[entry(1, 1, &bad_record)]),
            CoreError::WriteGrant(WriteGrantError::UnsupportedVersion),
        ),
        (
            "an empty network id",
            batch_of(&[entry(1, 1, &record(b"", 1))]),
            CoreError::WriteGrant(WriteGrantError::EmptyNetworkId),
        ),
    ]);
}

#[test]
fn entries_ascend_by_account_then_key_hash_then_network_id() {
    let abc = record(b"abc", 1);
    let abd = record(b"abd", 1);

    let accepted = [
        vec![entry(1, 9, &abd), entry(2, 1, &abc)],
        vec![entry(1, 1, &abd), entry(1, 2, &abc)],
        vec![entry(1, 1, &abc), entry(1, 1, &abd)],
    ];

    for entries in accepted {
        let batch = read(&batch_of(&entries)).unwrap();
        assert_eq!(batch.entries().len(), 2);
    }
}

#[test]
fn into_entries_hands_out_every_entry_in_the_order_of_the_batch() {
    let first = entry(1, 1, &record(b"abc", 1));
    let second = entry(1, 2, &record(b"abd", 2));
    let batch = read(&batch_of(&[first, second])).unwrap();

    let entries = batch.into_entries();

    let [first, second] = entries.as_slice() else {
        panic!("two entries expected");
    };
    assert_eq!(first.account_id(), &[1; 32]);
    assert_eq!(first.device_key_hash(), &[1; 32]);
    assert_eq!(first.grant().network_id().as_bytes(), b"abc");
    assert_eq!(second.account_id(), &[1; 32]);
    assert_eq!(second.device_key_hash(), &[2; 32]);
    assert_eq!(second.grant().network_id().as_bytes(), b"abd");
}

#[test]
fn the_reader_reserves_no_room_from_a_count_the_body_cannot_hold() {
    // A count of 65 535 over a body of one entry is refused as truncated at
    // the second entry, after one entry was read: nothing is sized by the count.
    let one = entry(1, 1, &record(b"abc", 1));

    let refused = refusal(&body(BATCH_VERSION, u16::MAX, std::slice::from_ref(&one)));

    assert_eq!(
        refused,
        refused_as(PayloadEnvelopeError::GrantBatchTruncated)
    );
}

/// Probe by method resolution: the inherent constant exists only for a type
/// that implements the trait, so a type without it reads `false`.
macro_rules! implements {
    ($type:ty, $bound:path) => {{
        struct Probe<T>(std::marker::PhantomData<T>);
        #[allow(
            dead_code,
            reason = "used only where the type does not implement the trait"
        )]
        trait Otherwise {
            const YES: bool = false;
        }
        impl<T> Otherwise for Probe<T> {}
        #[allow(
            dead_code,
            reason = "read only where the type implements the trait; the other expansions use the fallback"
        )]
        impl<T: $bound> Probe<T> {
            const YES: bool = true;
        }
        <Probe<$type>>::YES
    }};
}

/// Fails to compile unless the type of the borrowed value wipes itself on drop.
fn assert_zeroizes_on_drop<T: ZeroizeOnDrop>(_value: &T) {}

#[test]
fn the_batch_is_zeroized_through_its_field_and_has_no_debug_clone_or_display() {
    let batch = read(&from_hex(FROZEN_BODY)).unwrap();

    // Destructuring names every field type: a field that is not a wiped
    // `ReceivedWriteGrant` stops compiling here.
    let OwnGrantBatch { entries } = batch;
    let entry = entries.into_iter().next().unwrap();
    let OwnGrantEntry {
        account_id: _,
        device_key_hash: _,
        grant,
    } = entry;
    assert_zeroizes_on_drop(&grant);

    assert!(!implements!(OwnGrantBatch, Clone));
    assert!(!implements!(OwnGrantBatch, std::fmt::Debug));
    assert!(!implements!(OwnGrantBatch, std::fmt::Display));
    assert!(!implements!(OwnGrantEntry, Clone));
    assert!(!implements!(OwnGrantEntry, std::fmt::Debug));
    assert!(!implements!(OwnGrantEntry, std::fmt::Display));
    assert!(!implements!(OutgoingOwnGrant<'static>, Clone));
    assert!(!implements!(OutgoingOwnGrant<'static>, std::fmt::Debug));
    assert!(!implements!(OutgoingOwnGrant<'static>, std::fmt::Display));
}

#[test]
fn the_probe_sees_a_type_that_does_implement_the_trait() {
    assert!(implements!(String, Clone));
    assert!(implements!(String, std::fmt::Debug));
}

fn grant_of(network: &[u8], mailbox: u8) -> WriteGrant {
    WriteGrant::new(
        NetworkId::new(network.to_vec()).unwrap(),
        MailboxId::new([mailbox; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        1,
    )
}

#[test]
fn the_plan_counts_the_header_and_every_entry() {
    let account = *mothers::account_keys_a().unwrap().account_id();
    let key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let first = grant_of(b"abc", 1);
    let second = grant_of(b"abd", 1);
    let entries = [
        OutgoingOwnGrant::new(&account, &key, &first),
        OutgoingOwnGrant::new(&account, &key, &second),
    ];

    let length = planned_length(&entries).unwrap();

    assert_eq!(length, 3 + 2 * (64 + first.encoded_len()));
    assert_eq!(planned_length(&entries[..1]).unwrap(), 3 + 64 + 77);
}

#[test]
fn the_plan_refuses_what_the_reader_refuses() {
    let account = *mothers::account_keys_a().unwrap().account_id();
    let key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let low = grant_of(b"abc", 1);
    let high = grant_of(b"abd", 1);
    let ascending = [
        OutgoingOwnGrant::new(&account, &key, &low),
        OutgoingOwnGrant::new(&account, &key, &high),
    ];
    let descending = [
        OutgoingOwnGrant::new(&account, &key, &high),
        OutgoingOwnGrant::new(&account, &key, &low),
    ];
    let equal = [
        OutgoingOwnGrant::new(&account, &key, &low),
        OutgoingOwnGrant::new(&account, &key, &low),
    ];

    assert!(planned_length(&ascending).is_ok());
    assert_eq!(
        planned_length(&[]),
        Err(refused_as(PayloadEnvelopeError::GrantBatchEmpty))
    );
    assert_eq!(
        planned_length(&descending),
        Err(refused_as(PayloadEnvelopeError::GrantBatchNotAscending))
    );
    assert_eq!(
        planned_length(&equal),
        Err(refused_as(PayloadEnvelopeError::GrantBatchNotAscending))
    );
}

#[test]
fn the_plan_refuses_more_entries_than_the_count_holds() {
    let account = *mothers::account_keys_a().unwrap().account_id();
    let key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let grant = grant_of(b"abc", 1);
    let entries: Vec<OutgoingOwnGrant<'_>> = (0..=usize::from(u16::MAX))
        .map(|_| OutgoingOwnGrant::new(&account, &key, &grant))
        .collect();

    assert_eq!(
        planned_length(&entries),
        Err(refused_as(PayloadEnvelopeError::BodyTooLarge))
    );
}

/// An envelope of version 1 with these entries, kind and body.
fn envelope(entries: &[(u8, &[u8])]) -> EnvelopeLayout {
    let mut bytes = vec![1];
    for (kind, body) in entries {
        bytes.push(*kind);
        bytes.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(body);
    }
    EnvelopeLayout::locate(&bytes).unwrap()
}

#[test]
fn the_kind_rule_of_the_own_account_wants_exactly_one_batch_entry() {
    let batch = from_hex(FROZEN_BODY);
    let grant = record(b"abc", 1);
    let own = PayloadOrigin::OwnAccount;

    assert_eq!(own.check(&envelope(&[(0x0D, &batch)])), Ok(()));
    for refused in [
        envelope(&[(0x01, b"text")]),
        envelope(&[(0x0C, &grant)]),
        envelope(&[(0x01, b"text"), (0x0D, &batch)]),
        envelope(&[(0x0C, &grant), (0x0D, &batch)]),
    ] {
        assert_eq!(
            own.check(&refused),
            Err(PayloadEnvelopeError::OwnPayloadNotGrantBatch)
        );
    }
}

#[test]
fn the_kind_rule_of_another_account_refuses_a_batch_entry_and_nothing_else() {
    let batch = from_hex(FROZEN_BODY);
    let grant = record(b"abc", 1);
    let other = PayloadOrigin::OtherAccount;

    assert_eq!(other.check(&envelope(&[(0x01, b"text")])), Ok(()));
    assert_eq!(
        other.check(&envelope(&[(0x01, b"text"), (0x0C, &grant)])),
        Ok(())
    );
    assert_eq!(
        other.check(&envelope(&[(0x0D, &batch)])),
        Err(PayloadEnvelopeError::GrantBatchFromAnotherAccount)
    );
    assert_eq!(
        other.check(&envelope(&[(0x01, b"text"), (0x0D, &batch)])),
        Err(PayloadEnvelopeError::GrantBatchFromAnotherAccount)
    );
}

#[test]
fn the_origin_is_the_account_the_message_claims() {
    let alice = *mothers::account_keys_a().unwrap().account_id();
    let bob = *mothers::account_keys_b().unwrap().account_id();

    assert_eq!(PayloadOrigin::of(&alice, &alice), PayloadOrigin::OwnAccount);
    assert_eq!(PayloadOrigin::of(&alice, &bob), PayloadOrigin::OtherAccount);
}
