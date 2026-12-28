// SPDX-License-Identifier: AGPL-3.0-only
//! The username a device last published in a network: it loads back after a restart, moves forward
//! by compare-and-swap only, keeps the signed bytes of the step it is sending (one record for each
//! key that is left), and a damaged value is refused and never rewritten.

use super::support::Profile;
use pigeon_core::handle_publication::{HeldName, IndexKeys, PublicationState};
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::handle::name::HandleName;
use pigeon_proto::handle_entry::{HandleEntry, HandleKind, HandleNameField, SignedHandleEntry};
use pigeon_proto::identity_records::{
    ACCOUNT_ID_BYTES, CLASSICAL_SIGNATURE_BYTES, IDENTITY_PQ_PUBLIC_KEY_BYTES,
    IDENTITY_PUBLIC_KEY_BYTES, NetworkId, POST_QUANTUM_SIGNATURE_BYTES, RecordSignature,
};
use pigeon_store::error::{OwnRecordError, StoreError};
use pigeon_store::own_handles::{OwnHandle, PendingStep, StepRole, load, record_name, replace};

const BOTH: IndexKeys = IndexKeys {
    full_handle: true,
    name: true,
};
const FULL_ONLY: IndexKeys = IndexKeys {
    full_handle: true,
    name: false,
};
const NAME_ONLY: IndexKeys = IndexKeys {
    full_handle: false,
    name: true,
};

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

/// `name` whose choice is `state`, held under exactly the keys of that choice.
fn published(name: &str, state: PublicationState) -> HeldName {
    row(name, state, state.keys())
}

fn row(name: &str, choice: PublicationState, held: IndexKeys) -> HeldName {
    let name = HandleName::from_canonical(name.as_bytes()).unwrap();
    HeldName::new(name, choice, held).expect("one of the eight rows")
}

/// The `published_at` of the record `signed` makes.
const SIGNED_AT: u64 = 1_800_000_123;

/// One canonical `HandleEntry` record for the key of `index`, with zeroed keys and signatures (the
/// store checks the encoding, never a signature); `version` tells two records apart.
fn record(kind: HandleKind, index: IndexKind, version: u64) -> Vec<u8> {
    changed(kind, index, version, |_| {})
}

/// As [`record`], after `change`.
fn changed(
    kind: HandleKind,
    index: IndexKind,
    version: u64,
    change: impl FnOnce(&mut SignedHandleEntry),
) -> Vec<u8> {
    let mut signed = SignedHandleEntry {
        fields: HandleEntry {
            kind,
            index: index.into(),
            name: HandleNameField::new(b"alice".to_vec()).unwrap(),
            account_id: [0; ACCOUNT_ID_BYTES],
            identity_public_key: [0; IDENTITY_PUBLIC_KEY_BYTES],
            identity_pq_public_key: Box::new([0; IDENTITY_PQ_PUBLIC_KEY_BYTES]),
            network_id: NetworkId::new(b"net".to_vec()).unwrap(),
            version,
            published_at: SIGNED_AT,
        },
        signature: zero_signature(0),
    };
    change(&mut signed);
    signed.encode()
}

fn zero_signature(first_byte: u8) -> RecordSignature {
    let mut classical = [0; CLASSICAL_SIGNATURE_BYTES];
    classical[0] = first_byte;
    RecordSignature::new(classical, Box::new([0; POST_QUANTUM_SIGNATURE_BYTES]))
}

/// The records of a step of `kind`: one for each key of `keys`, full-handle first.
fn records(kind: HandleKind, keys: IndexKeys, version: u64) -> Vec<Vec<u8>> {
    keys.kinds()
        .into_iter()
        .map(|index| record(kind, index, version))
        .collect()
}

/// An entry of `version` that is still to be sent under `keys`.
fn pending(keys: IndexKeys, version: u64) -> PendingStep {
    pending_as(StepRole::Plain, keys, version)
}

/// As [`pending`], in `role`.
fn pending_as(role: StepRole, keys: IndexKeys, version: u64) -> PendingStep {
    PendingStep::new(records(HandleKind::Entry, keys, version), role).unwrap()
}

/// As [`pending`], for a withdrawal.
fn withdrawing(keys: IndexKeys, version: u64) -> PendingStep {
    PendingStep::new(
        records(HandleKind::Withdrawal, keys, version),
        StepRole::Plain,
    )
    .unwrap()
}

/// What the store says of a value it does not write.
const MALFORMED: Option<StoreError> =
    Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed));

fn handle(version: u64, step: Option<PendingStep>) -> OwnHandle {
    OwnHandle::new(
        Some(published("alice", PublicationState::FindableByName)),
        Some(1_800_000_000),
        version,
        step,
    )
}

#[test]
fn a_network_where_nothing_was_published_loads_none() {
    let profile = Profile::new();
    assert!(load(&profile.database, &network(b"net")).unwrap().is_none());
}

#[test]
fn what_was_published_loads_back_exactly_after_a_restart() {
    let mut profile = Profile::new();
    let held = handle(3, Some(pending(BOTH, 1)));
    replace(&profile.database, &network(b"net"), None, &held).unwrap();

    profile.restart();

    assert_eq!(
        load(&profile.database, &network(b"net")).unwrap(),
        Some(held)
    );
}

#[test]
fn a_name_that_was_unpublished_is_kept_with_its_state() {
    let profile = Profile::new();
    let held = OwnHandle::new(
        Some(published("alice", PublicationState::NotPublished)),
        Some(7),
        2,
        None,
    );
    replace(&profile.database, &network(b"net"), None, &held).unwrap();
    assert_eq!(
        load(&profile.database, &network(b"net")).unwrap(),
        Some(held)
    );
}

#[test]
fn a_state_before_the_first_name_loads_with_no_name() {
    let profile = Profile::new();
    let held = OwnHandle::new(None, None, 0, None);
    replace(&profile.database, &network(b"net"), None, &held).unwrap();
    assert_eq!(
        load(&profile.database, &network(b"net")).unwrap(),
        Some(held)
    );
}

#[test]
fn each_network_has_its_own_record() {
    let profile = Profile::new();
    replace(&profile.database, &network(b"one"), None, &handle(1, None)).unwrap();
    replace(&profile.database, &network(b"two"), None, &handle(5, None)).unwrap();
    assert_eq!(
        load(&profile.database, &network(b"one"))
            .unwrap()
            .unwrap()
            .last_version(),
        1
    );
    assert_eq!(
        load(&profile.database, &network(b"two"))
            .unwrap()
            .unwrap()
            .last_version(),
        5
    );
}

#[test]
fn a_higher_version_replaces_the_stored_one() {
    let profile = Profile::new();
    let first = handle(1, Some(pending(BOTH, 1)));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let second = handle(2, Some(pending(FULL_ONLY, 2)));
    replace(&profile.database, &network(b"net"), Some(&first), &second).unwrap();
    assert_eq!(
        load(&profile.database, &network(b"net")).unwrap(),
        Some(second)
    );
}

#[test]
fn a_lower_version_is_refused() {
    let profile = Profile::new();
    let first = handle(4, None);
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    assert_eq!(
        replace(
            &profile.database,
            &network(b"net"),
            Some(&first),
            &handle(3, None)
        )
        .err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
    assert_eq!(
        load(&profile.database, &network(b"net")).unwrap(),
        Some(first)
    );
}

#[test]
fn other_signed_bytes_at_the_stored_version_are_refused_and_the_first_stay() {
    let profile = Profile::new();
    let first = handle(1, Some(pending(BOTH, 1)));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let resigned = handle(1, Some(pending(BOTH, 2)));
    assert_eq!(
        replace(&profile.database, &network(b"net"), Some(&first), &resigned).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
    assert_eq!(
        load(&profile.database, &network(b"net")).unwrap(),
        Some(first)
    );
}

#[test]
fn at_the_stored_version_the_pending_step_only_loses_keys_and_then_goes() {
    let profile = Profile::new();
    let first = handle(1, Some(pending(BOTH, 1)));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let half = handle(1, Some(pending(FULL_ONLY, 1)));
    replace(&profile.database, &network(b"net"), Some(&first), &half).unwrap();
    let done = handle(1, None);
    replace(&profile.database, &network(b"net"), Some(&half), &done).unwrap();
    // A step that is over cannot come back, nor can a key that was sent.
    for back in [&half, &first] {
        assert_eq!(
            replace(&profile.database, &network(b"net"), Some(&done), back).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
        );
    }
}

#[test]
fn another_name_or_time_at_the_stored_version_is_refused() {
    let profile = Profile::new();
    let first = handle(1, None);
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let renamed = OwnHandle::new(
        Some(published("alicia", PublicationState::FindableByName)),
        Some(1_800_000_000),
        1,
        None,
    );
    let retimed = OwnHandle::new(
        Some(published("alice", PublicationState::FindableByName)),
        Some(1_800_000_001),
        1,
        None,
    );
    for other in [&renamed, &retimed] {
        assert_eq!(
            replace(&profile.database, &network(b"net"), Some(&first), other).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
        );
    }
}

#[test]
fn a_stale_read_loses_the_compare_and_swap_and_nothing_is_written() {
    let profile = Profile::new();
    let read = handle(1, None);
    replace(&profile.database, &network(b"net"), None, &read).unwrap();
    replace(
        &profile.database,
        &network(b"net"),
        Some(&read),
        &handle(2, None),
    )
    .unwrap();
    assert_eq!(
        replace(
            &profile.database,
            &network(b"net"),
            Some(&read),
            &handle(3, None)
        )
        .err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert_eq!(
        load(&profile.database, &network(b"net"))
            .unwrap()
            .unwrap()
            .last_version(),
        2
    );
}

#[test]
fn a_first_write_over_a_stored_record_loses() {
    let profile = Profile::new();
    replace(&profile.database, &network(b"net"), None, &handle(1, None)).unwrap();
    assert_eq!(
        replace(&profile.database, &network(b"net"), None, &handle(2, None)).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
}

/// The kind, the keys left and the time come from the records, and nothing else says them.
#[test]
fn a_pending_step_reads_its_kind_its_keys_and_its_time_from_its_records() {
    for kind in [HandleKind::Entry, HandleKind::Withdrawal] {
        for keys in [FULL_ONLY, NAME_ONLY, BOTH] {
            let step = PendingStep::new(records(kind, keys, 1), StepRole::Plain).unwrap();
            assert_eq!(
                (step.kind(), step.unsent(), step.published_at()),
                (kind, keys, SIGNED_AT),
                "{kind:?} under {keys:?}"
            );
            assert_eq!(step.role(), StepRole::Plain);
        }
    }
}

#[test]
fn a_pending_step_gives_its_records_one_by_one_full_handle_first() {
    let step = pending(BOTH, 1);
    let full = record(HandleKind::Entry, IndexKind::FullHandle, 1);
    let by_name = record(HandleKind::Entry, IndexKind::Name, 1);
    assert_ne!(full, by_name);
    assert_eq!(
        step.next_unsent(),
        Some((IndexKind::FullHandle, full.as_slice()))
    );
    let rest = step.without(FULL_ONLY).expect("the name key is left");
    assert_eq!(
        rest.next_unsent(),
        Some((IndexKind::Name, by_name.as_slice()))
    );
    // The other order: a key that is sent leaves with its own record only.
    let rest = step.without(NAME_ONLY).expect("the full handle is left");
    assert_eq!(
        rest.next_unsent(),
        Some((IndexKind::FullHandle, full.as_slice()))
    );
}

/// A set of records that is not one step: what it is, and the records in the order given.
fn no_step() -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let full = || record(HandleKind::Entry, IndexKind::FullHandle, 1);
    let by_name = || record(HandleKind::Entry, IndexKind::Name, 1);
    let retired = |byte: u8| {
        let mut old = full();
        old[0] = byte;
        old
    };
    vec![
        ("no record", vec![]),
        ("three records", vec![full(), by_name(), by_name()]),
        ("two for the full handle", vec![full(), full()]),
        ("two for the name", vec![by_name(), by_name()]),
        ("the name before the full handle", vec![by_name(), full()]),
        ("an entry of the retired kind", vec![retired(0x01)]),
        ("a withdrawal of the retired kind", vec![retired(0x02)]),
        (
            "a retired kind beside a good one",
            vec![retired(0x01), by_name()],
        ),
        ("no record at all", vec![b"signed once".to_vec()]),
        ("an empty record", vec![vec![]]),
        ("a good one and an empty one", vec![full(), vec![]]),
    ]
}

/// Two records, one for each index, that are not of one step: each differs in one signed field.
fn two_steps() -> Vec<(&'static str, Vec<Vec<u8>>)> {
    type Change = fn(&mut HandleEntry);
    let changes: [(&str, Change); 8] = [
        ("kind", |fields| fields.kind = HandleKind::Withdrawal),
        ("name", |fields| {
            fields.name = HandleNameField::new(b"alicf".to_vec()).unwrap();
        }),
        ("account", |fields| fields.account_id[31] = 1),
        ("identity key", |fields| fields.identity_public_key[32] = 1),
        ("post-quantum key", |fields| {
            fields.identity_pq_public_key[2591] = 1;
        }),
        ("network", |fields| {
            fields.network_id = NetworkId::new(b"nes".to_vec()).unwrap();
        }),
        ("version", |fields| fields.version = 2),
        ("time", |fields| fields.published_at += 1),
    ];
    changes
        .into_iter()
        .map(|(field, change)| {
            let other = changed(HandleKind::Entry, IndexKind::Name, 1, |signed| {
                change(&mut signed.fields);
            });
            let full = record(HandleKind::Entry, IndexKind::FullHandle, 1);
            (field, vec![full, other])
        })
        .collect()
}

#[test]
fn records_that_are_not_one_step_are_refused() {
    for (what, records) in no_step().into_iter().chain(two_steps()) {
        let step = PendingStep::new(records, StepRole::Plain);
        assert_eq!(step.err(), MALFORMED, "{what}");
    }
    // The control: the pair alone is a step, also when only the signatures differ more.
    let full = record(HandleKind::Entry, IndexKind::FullHandle, 1);
    let signed_apart = changed(HandleKind::Entry, IndexKind::Name, 1, |signed| {
        signed.signature = zero_signature(9);
    });
    assert!(PendingStep::new(vec![full, signed_apart], StepRole::Plain).is_ok());
}

#[test]
fn a_pending_step_keeps_the_time_of_its_records_for_the_rest_of_the_step() {
    let step = pending(BOTH, 1);
    assert_eq!(step.published_at(), SIGNED_AT);
    assert_eq!(step.without(FULL_ONLY).unwrap().published_at(), SIGNED_AT);
    let later = changed(HandleKind::Entry, IndexKind::Name, 2, |signed| {
        signed.fields.published_at = SIGNED_AT + 7;
    });
    let other = PendingStep::new(vec![later], StepRole::Plain).unwrap();
    assert_eq!(other.published_at(), SIGNED_AT + 7);
}

#[test]
fn the_name_of_the_record_is_the_hex_of_the_network() {
    assert_eq!(record_name(&network(b"net")), "own.handle.v1.6e6574");
}

/// The stored value of `alice`, findable by name since 1 800 000 000 at version 1, written out by
/// hand: `format`, then the fields, then `kept` (the pending step with its flag).
fn stored(format: u8, kept: &[u8]) -> Vec<u8> {
    [
        &[format, 1, 2, 5][..],
        b"alice",
        &[1],
        &1_800_000_000_u64.to_be_bytes(),
        &1_u64.to_be_bytes(),
        &0_u64.to_be_bytes(),
        &[0],
        kept,
    ]
    .concat()
}

/// A pending step written out by hand: the flag, the role, how many records, and each record behind
/// its length.
fn kept(role: u8, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![1, role, u8::try_from(records.len()).unwrap()];
    for record in records {
        out.extend_from_slice(&u16::try_from(record.len()).unwrap().to_be_bytes());
        out.extend_from_slice(record);
    }
    out
}

/// The byte of each role.
const ROLES: [(u8, StepRole); 4] = [
    (0, StepRole::Plain),
    (1, StepRole::Renewal),
    (2, StepRole::FirstName),
    (3, StepRole::Rename),
];

/// What the store holds for `net`.
fn stored_in(profile: &Profile) -> Vec<u8> {
    let name = record_name(&network(b"net"));
    profile.database.get(&name).unwrap().unwrap().to_vec()
}

#[test]
fn the_stored_value_is_format_3_with_one_record_for_each_key_left() {
    let profile = Profile::new();
    let net = network(b"net");
    let both = records(HandleKind::Entry, BOTH, 1);
    let first = handle(1, Some(pending(BOTH, 1)));
    replace(&profile.database, &net, None, &first).unwrap();
    assert!(
        stored_in(&profile) == stored(3, &kept(0, &both)),
        "both keys"
    );

    // The full handle is answered: its record leaves the store, the other one stays as signed.
    let half = handle(1, first.pending().unwrap().without(FULL_ONLY));
    replace(&profile.database, &net, Some(&first), &half).unwrap();
    assert!(
        stored_in(&profile) == stored(3, &kept(0, &both[1..])),
        "the name key"
    );

    let done = handle(1, None);
    replace(&profile.database, &net, Some(&half), &done).unwrap();
    assert_eq!(stored_in(&profile), stored(3, &[0]), "no step");
}

#[test]
fn the_role_of_a_kept_entry_is_one_byte_of_the_stored_value_and_loads_back() {
    for (byte, role) in ROLES {
        let profile = Profile::new();
        let net = network(b"net");
        let entry = handle(1, Some(pending_as(role, NAME_ONLY, 1)));
        replace(&profile.database, &net, None, &entry).unwrap();
        let records = records(HandleKind::Entry, NAME_ONLY, 1);
        assert_eq!(stored_in(&profile), stored(3, &kept(byte, &records)));
        let loaded = load(&profile.database, &net).unwrap().unwrap();
        assert_eq!(loaded.pending().unwrap().role(), role);
        assert_eq!(loaded, entry);
    }
}

/// Puts `value` in the place of the record of `net`, and asserts that it is refused and left as it
/// is.
#[track_caller]
fn assert_refused(profile: &Profile, value: &[u8], what: &str) {
    let net = network(b"net");
    let name = record_name(&net);
    profile.database.put(&name, value).unwrap();
    assert_eq!(load(&profile.database, &net).err(), MALFORMED, "{what}");
    assert!(stored_in(profile) == value, "{what}: it was rewritten");
}

/// Each case changes one thing of a value that loads.
#[test]
fn a_damaged_stored_value_is_refused_whole_and_never_rewritten() {
    let profile = Profile::new();
    let net = network(b"net");
    let both = kept(0, &records(HandleKind::Entry, BOTH, 1));
    let good = stored(3, &both);
    profile.database.put(&record_name(&net), &good).unwrap();
    assert_eq!(
        load(&profile.database, &net),
        Ok(Some(handle(1, Some(pending(BOTH, 1))))),
        "the control"
    );
    // format, name present, state, name length, "alice", time present and time, version, floor.
    let entries_from_at = 1 + 1 + 1 + 1 + "alice".len() + 1 + 8 + 8 + 8;
    let kept_at = entries_from_at + 1;
    for (what, at, byte) in [
        ("an unknown format", 0, 4),
        ("an unknown name flag", 1, 2),
        ("an unknown row", 2, 8),
        ("a name that is not canonical", 4, b'A'),
        ("an unknown entries flag", entries_from_at, 2),
        ("an unknown step flag", kept_at, 2),
        ("an unknown role", kept_at + 1, 4),
        ("the last byte as a role", kept_at + 1, u8::MAX),
        ("no record", kept_at + 2, 0),
        ("fewer records than there are", kept_at + 2, 1),
        ("more records than there are", kept_at + 2, 3),
        ("a record of an unknown kind", kept_at + 5, 9),
    ] {
        let mut damaged = good.clone();
        damaged[at] = byte;
        assert_refused(&profile, &damaged, what);
    }
    let trailing = [good.as_slice(), &[0]].concat();
    assert_refused(&profile, &trailing, "a byte after the end");
    assert_refused(&profile, &good[..good.len() - 1], "a byte short");
}

/// Alice is findable by name, a node holds both keys, and the person withdrew the name key: a kept
/// withdrawal of it loads as a plain step and in no role of an entry.
#[test]
fn a_kept_withdrawal_in_the_role_of_an_entry_is_refused() {
    let profile = Profile::new();
    let mut fields = stored(3, &[]);
    fields[2] = 7;
    let records = records(HandleKind::Withdrawal, NAME_ONLY, 1);
    let as_role = |byte: u8| [fields.as_slice(), &kept(byte, &records)].concat();
    let net = network(b"net");
    profile
        .database
        .put(&record_name(&net), &as_role(0))
        .unwrap();
    assert!(load(&profile.database, &net).is_ok(), "the control");
    for (byte, role) in ROLES.into_iter().skip(1) {
        assert_refused(&profile, &as_role(byte), &format!("{role:?}"));
    }
}

#[test]
fn a_stored_step_whose_records_are_not_one_step_is_refused() {
    let profile = Profile::new();
    for (what, records) in no_step().into_iter().chain(two_steps()) {
        assert_refused(&profile, &stored(3, &kept(0, &records)), what);
    }
}

/// Format 1 kept one record for every key, whose kind byte named no index. A value of it without
/// a step would load field by field, and say that a name is published which no reader finds.
#[test]
fn a_stored_value_of_format_1_is_refused_with_and_without_a_kept_step() {
    let profile = Profile::new();
    assert_refused(&profile, &stored(1, &[0]), "no step");
    let mut old_record = record(HandleKind::Entry, IndexKind::FullHandle, 1);
    old_record[0] = 0x01;
    // The step of format 1: the renewal flag, the kind, the keys, the time before, the record.
    let old_step = [
        &[1, 0, 1, 3, 1][..],
        &7_u64.to_be_bytes(),
        &u16::try_from(old_record.len()).unwrap().to_be_bytes(),
        &old_record,
    ]
    .concat();
    assert_refused(&profile, &stored(1, &old_step), "a step of format 1");
    assert_refused(&profile, &stored(3, &old_step), "that step in format 3");
    let new_step = kept(0, &records(HandleKind::Entry, BOTH, 1));
    assert_refused(&profile, &stored(1, &new_step), "a new step in format 1");
}

/// Format 2 kept the renewal flag and the time of the name before the step in the place of the role.
#[test]
fn a_stored_value_of_format_2_is_refused_with_and_without_a_kept_step() {
    let profile = Profile::new();
    assert_refused(&profile, &stored(2, &[0]), "no step");
    let new_step = kept(0, &records(HandleKind::Entry, BOTH, 1));
    // The flag, the renewal flag and the time before, then the count and the records as now.
    let old_step = [&[1, 0, 1][..], &7_u64.to_be_bytes(), &new_step[2..]].concat();
    assert_refused(&profile, &stored(2, &old_step), "a step of format 2");
    assert_refused(&profile, &stored(3, &old_step), "that step in format 3");
    assert_refused(&profile, &stored(2, &new_step), "a new step in format 2");
}

/// At one version the step only loses records: what is left has the bytes that were signed.
#[test]
fn a_record_signed_again_for_a_key_that_is_left_is_refused_at_the_stored_version() {
    let profile = Profile::new();
    let net = network(b"net");
    let first = handle(1, Some(pending(BOTH, 1)));
    replace(&profile.database, &net, None, &first).unwrap();
    let signed_again = |index| {
        changed(HandleKind::Entry, index, 1, |signed| {
            signed.signature = zero_signature(9);
        })
    };
    let kept_full = record(HandleKind::Entry, IndexKind::FullHandle, 1);
    for (what, records) in [
        (
            "both kept, the name signed again",
            vec![kept_full, signed_again(IndexKind::Name)],
        ),
        (
            "the full handle sent, the name signed again",
            vec![signed_again(IndexKind::Name)],
        ),
        (
            "the name sent, the full handle signed again",
            vec![signed_again(IndexKind::FullHandle)],
        ),
    ] {
        let again = handle(1, Some(PendingStep::new(records, StepRole::Plain).unwrap()));
        assert_eq!(
            replace(&profile.database, &net, Some(&first), &again).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer)),
            "{what}"
        );
    }
    assert_eq!(load(&profile.database, &net).unwrap(), Some(first));
}

#[test]
fn a_step_that_moves_the_pending_keys_may_move_the_name_state_and_time_with_it() {
    let profile = Profile::new();
    let first = handle(1, Some(pending(BOTH, 1)));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let after_a_refusal = OwnHandle::new(
        Some(published("alice", PublicationState::FullHandleOnly)),
        Some(7),
        1,
        Some(pending(FULL_ONLY, 1)),
    );
    replace(
        &profile.database,
        &network(b"net"),
        Some(&first),
        &after_a_refusal,
    )
    .unwrap();
    // The same keys left changes nothing else.
    let retimed = OwnHandle::new(
        Some(published("alice", PublicationState::FullHandleOnly)),
        Some(8),
        1,
        Some(pending(FULL_ONLY, 1)),
    );
    assert_eq!(
        replace(
            &profile.database,
            &network(b"net"),
            Some(&after_a_refusal),
            &retimed
        )
        .err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
}

#[test]
fn a_pending_step_loads_back_and_a_step_of_another_kind_is_not_a_continuation() {
    let profile = Profile::new();
    let first = handle(1, Some(pending(BOTH, 1)));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    assert_eq!(
        load(&profile.database, &network(b"net")).unwrap(),
        Some(first.clone())
    );
    let other = handle(1, Some(withdrawing(FULL_ONLY, 1)));
    assert_eq!(
        replace(&profile.database, &network(b"net"), Some(&first), &other).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
}

#[test]
fn a_pending_step_without_a_sent_key_keeps_the_rest_of_the_step_and_without_all_of_them_is_over() {
    let step = withdrawing(BOTH, 1);
    let rest = step.without(FULL_ONLY).expect("the name key is left");
    assert_eq!(rest.unsent(), NAME_ONLY);
    assert_eq!(rest.kind(), HandleKind::Withdrawal);
    let by_name = record(HandleKind::Withdrawal, IndexKind::Name, 1);
    assert_eq!(
        rest.next_unsent(),
        Some((IndexKind::Name, by_name.as_slice()))
    );
    assert_eq!(rest.role(), StepRole::Plain);
    assert!(step.without(BOTH).is_none());
}

/// The choice of the person and the held keys of each row byte, 0 to 7.
const ROWS: [(PublicationState, IndexKeys); 8] = [
    (PublicationState::NotPublished, IndexKeys::NONE),
    (PublicationState::FullHandleOnly, FULL_ONLY),
    (PublicationState::FindableByName, BOTH),
    (PublicationState::FindableByName, NAME_ONLY),
    (PublicationState::NotPublished, FULL_ONLY),
    (PublicationState::NotPublished, NAME_ONLY),
    (PublicationState::NotPublished, BOTH),
    (PublicationState::FullHandleOnly, BOTH),
];

#[test]
fn every_row_loads_back_and_an_unknown_one_is_refused() {
    let profile = Profile::new();
    for (code, (choice, keys)) in ROWS.into_iter().enumerate() {
        let code = u8::try_from(code).unwrap();
        let net = network(&[b'n', code]);
        let held = OwnHandle::new(Some(row("alice", choice, keys)), Some(5), 4, None);
        replace(&profile.database, &net, None, &held).unwrap();

        let loaded = load(&profile.database, &net).unwrap().unwrap();

        assert_eq!(loaded, held);
        let current = loaded.current().expect("a name was used");
        assert_eq!((current.choice(), current.held()), (choice, keys));
        assert_eq!(current.name().as_str(), "alice");
        let stored = profile.database.get(&record_name(&net)).unwrap().unwrap();
        assert_eq!(stored[2], code, "{choice:?} {keys:?}");
        for unknown in [8, u8::MAX] {
            let mut damaged = stored.to_vec();
            damaged[2] = unknown;
            profile.database.put(&record_name(&net), &damaged).unwrap();
            assert_eq!(
                load(&profile.database, &net).err(),
                Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
            );
        }
    }
}

/// Each row against an entry and a withdrawal kept under the full-handle key, the name key and
/// both: an entry belongs to keys that are held and wanted, a withdrawal to keys that are held
/// and not wanted.
#[test]
fn a_kept_step_outside_its_row_is_refused() {
    use HandleKind::{Entry, Withdrawal};
    let allowed = [
        (Entry, 1, FULL_ONLY),
        (Entry, 2, FULL_ONLY),
        (Entry, 2, NAME_ONLY),
        (Entry, 2, BOTH),
        (Entry, 3, NAME_ONLY),
        (Entry, 7, FULL_ONLY),
        (Withdrawal, 4, FULL_ONLY),
        (Withdrawal, 5, NAME_ONLY),
        (Withdrawal, 6, FULL_ONLY),
        (Withdrawal, 6, NAME_ONLY),
        (Withdrawal, 6, BOTH),
        (Withdrawal, 7, NAME_ONLY),
    ];
    let profile = Profile::new();
    for (at, (choice, held)) in ROWS.into_iter().enumerate() {
        for kind in [Entry, Withdrawal] {
            for keys in [FULL_ONLY, NAME_ONLY, BOTH] {
                let step = PendingStep::new(records(kind, keys, 3), StepRole::Plain).unwrap();
                let own = OwnHandle::new(Some(row("alice", choice, held)), Some(7), 4, Some(step));
                let net = network(&[
                    b'n',
                    u8::try_from(at).unwrap(),
                    u8::from(kind == Entry),
                    u8::from(keys.full_handle),
                    u8::from(keys.name),
                ]);
                replace(&profile.database, &net, None, &own).unwrap();

                let loaded = load(&profile.database, &net);

                if allowed.contains(&(kind, at, keys)) {
                    let loaded = loaded.unwrap().unwrap();
                    assert_eq!(loaded, own);
                    let pending = loaded.pending().expect("a step is pending");
                    assert_eq!((pending.kind(), pending.unsent()), (kind, keys));
                    assert_eq!(pending.role(), StepRole::Plain);
                } else {
                    assert_eq!(
                        loaded.err(),
                        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed)),
                        "{kind:?} under {keys:?} in row {at}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_kept_step_with_no_name_is_refused() {
    let profile = Profile::new();
    let own = OwnHandle::new(None, None, 1, Some(pending(BOTH, 1)));
    replace(&profile.database, &network(b"net"), None, &own).unwrap();
    assert_eq!(
        load(&profile.database, &network(b"net")).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
    );
}

#[test]
fn the_published_at_of_the_last_record_rises_with_progress_and_never_falls_at_one_version() {
    let profile = Profile::new();
    let net = network(b"net");
    let first = handle(1, Some(pending(BOTH, 1))).with_last_published_at(1_800_000_000);
    replace(&profile.database, &net, None, &first).unwrap();
    let loaded = load(&profile.database, &net).unwrap().unwrap();
    assert_eq!(loaded.last_published_at(), 1_800_000_000);
    assert_eq!(loaded, first);
    let not_newer = Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer));
    // A lower time is refused even with progress.
    let lowered = handle(1, Some(pending(FULL_ONLY, 1))).with_last_published_at(5);
    assert_eq!(
        replace(&profile.database, &net, Some(&first), &lowered).err(),
        not_newer
    );
    // A higher time with no progress of the pending step is refused too.
    let raised_alone = handle(1, Some(pending(BOTH, 1))).with_last_published_at(1_800_000_050);
    assert_eq!(
        replace(&profile.database, &net, Some(&first), &raised_alone).err(),
        not_newer
    );
    // A higher time together with a key that left the pending step is taken.
    let raised = handle(1, Some(pending(FULL_ONLY, 1))).with_last_published_at(1_800_000_050);
    replace(&profile.database, &net, Some(&first), &raised).unwrap();
    assert_eq!(
        load(&profile.database, &net)
            .unwrap()
            .unwrap()
            .last_published_at(),
        1_800_000_050
    );
    let later = handle(2, None).with_last_published_at(1_800_000_100);
    replace(&profile.database, &net, Some(&raised), &later).unwrap();
}

#[test]
fn a_higher_version_may_carry_lower_held_times() {
    let profile = Profile::new();
    let net = network(b"net");
    let far_future = 1_800_000_000 + 3 * 365 * 86_400;
    let held = OwnHandle::new(
        Some(published("alice", PublicationState::FindableByName)),
        Some(far_future),
        1,
        None,
    )
    .with_last_published_at(far_future);
    replace(&profile.database, &net, None, &held).unwrap();
    let dropped = OwnHandle::new(
        Some(published("alice", PublicationState::FindableByName)),
        Some(0),
        2,
        None,
    );
    replace(&profile.database, &net, Some(&held), &dropped).unwrap();
    let loaded = load(&profile.database, &net).unwrap().unwrap();
    assert_eq!(loaded.last_published_at(), 0);
    assert_eq!(loaded.name_published_at(), Some(0));
    assert_eq!(loaded.last_version(), 2);
}

#[test]
fn the_oldest_held_entry_time_loads_back_and_is_none_when_nothing_is_held() {
    let profile = Profile::new();
    let held = handle(1, None).with_entries_from(Some(1_700_000_000));
    replace(&profile.database, &network(b"one"), None, &held).unwrap();
    let none = handle(1, None);
    replace(&profile.database, &network(b"two"), None, &none).unwrap();

    let loaded = load(&profile.database, &network(b"one")).unwrap().unwrap();
    assert_eq!(loaded.entries_from(), Some(1_700_000_000));
    assert_eq!(loaded, held);
    let loaded = load(&profile.database, &network(b"two")).unwrap().unwrap();
    assert_eq!(loaded.entries_from(), None);
}

#[test]
fn the_oldest_held_entry_time_may_change_with_a_higher_version_or_with_progress_only() {
    let profile = Profile::new();
    let net = network(b"net");
    let not_newer = Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer));
    let first = handle(1, Some(pending(BOTH, 1))).with_entries_from(Some(100));
    replace(&profile.database, &net, None, &first).unwrap();
    // The same version with no progress of the step cannot move it, down or up.
    for other in [Some(50), Some(200), None] {
        let moved = handle(1, Some(pending(BOTH, 1))).with_entries_from(other);
        assert_eq!(
            replace(&profile.database, &net, Some(&first), &moved).err(),
            not_newer
        );
    }
    // A key that left the step moves it with the answer of the node.
    let progressed = handle(1, Some(pending(FULL_ONLY, 1))).with_entries_from(Some(0));
    replace(&profile.database, &net, Some(&first), &progressed).unwrap();
    assert_eq!(
        load(&profile.database, &net)
            .unwrap()
            .unwrap()
            .entries_from(),
        Some(0)
    );
    // A higher version may carry any value.
    let higher = handle(2, None).with_entries_from(Some(900));
    replace(&profile.database, &net, Some(&progressed), &higher).unwrap();
}

#[test]
fn an_entry_keeps_its_role_without_a_key_and_no_other_role_continues_it() {
    for (_, role) in ROLES {
        let profile = Profile::new();
        let net = network(b"net");
        let step = pending_as(role, BOTH, 1);
        let first = handle(1, Some(step.clone()));
        replace(&profile.database, &net, None, &first).unwrap();

        let rest = step.without(FULL_ONLY).expect("the name key is left");
        assert_eq!(rest.role(), role);
        for (_, other) in ROLES.into_iter().filter(|(_, other)| *other != role) {
            let changed = handle(1, Some(pending_as(other, FULL_ONLY, 1)));
            assert_eq!(
                replace(&profile.database, &net, Some(&first), &changed).err(),
                Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer)),
                "{role:?} to {other:?}"
            );
        }
        replace(
            &profile.database,
            &net,
            Some(&first),
            &handle(1, Some(rest)),
        )
        .unwrap();
    }
}

#[test]
fn the_entry_of_a_first_name_and_of_a_rename_introduce_a_name_and_no_other_role_does() {
    let introduces = ROLES.map(|(_, role)| (role, role.introduces_name()));
    assert_eq!(
        introduces,
        [
            (StepRole::Plain, false),
            (StepRole::Renewal, false),
            (StepRole::FirstName, true),
            (StepRole::Rename, true),
        ]
    );
}

#[test]
fn a_withdrawal_has_the_plain_role_only() {
    for (_, role) in ROLES {
        let step = PendingStep::new(records(HandleKind::Withdrawal, BOTH, 1), role);
        let expected = (role != StepRole::Plain).then_some(MALFORMED).flatten();
        assert_eq!(step.err(), expected, "{role:?}");
    }
}
