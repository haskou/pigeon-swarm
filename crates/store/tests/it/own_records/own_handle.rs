// SPDX-License-Identifier: AGPL-3.0-only
//! The username a device last published in a network: it loads back after a restart, moves forward
//! by compare-and-swap only, keeps the signed bytes of the step it is sending, and a damaged value
//! is refused and never rewritten.

use super::support::Profile;
use pigeon_core::handle_publication::{HeldName, IndexKeys, PublicationState};
use pigeon_crypto::handle::name::HandleName;
use pigeon_proto::handle_entry::{HandleEntry, HandleKind, HandleNameField, SignedHandleEntry};
use pigeon_proto::identity_records::{
    ACCOUNT_ID_BYTES, CLASSICAL_SIGNATURE_BYTES, IDENTITY_PQ_PUBLIC_KEY_BYTES,
    IDENTITY_PUBLIC_KEY_BYTES, NetworkId, POST_QUANTUM_SIGNATURE_BYTES, RecordSignature,
};
use pigeon_store::error::{OwnRecordError, StoreError};
use pigeon_store::own_handles::{OwnHandle, PendingStep, load, network_of, record_name, replace};

const BOTH: IndexKeys = IndexKeys {
    full_handle: true,
    name: true,
};
const FULL_ONLY: IndexKeys = IndexKeys {
    full_handle: true,
    name: false,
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

/// One canonical `HandleEntry` record with zeroed keys and signatures (the store checks the
/// encoding, never a signature); `version` tells two records apart.
fn signed(version: u64) -> Vec<u8> {
    record(HandleKind::Entry, version, SIGNED_AT)
}

/// As [`signed`], for a withdrawal.
fn withdrawn(version: u64) -> Vec<u8> {
    record(HandleKind::Withdrawal, version, SIGNED_AT)
}

fn record(kind: HandleKind, version: u64, published_at: u64) -> Vec<u8> {
    SignedHandleEntry {
        fields: HandleEntry {
            kind,
            name: HandleNameField::new(b"alice".to_vec()).unwrap(),
            account_id: [0; ACCOUNT_ID_BYTES],
            identity_public_key: [0; IDENTITY_PUBLIC_KEY_BYTES],
            identity_pq_public_key: Box::new([0; IDENTITY_PQ_PUBLIC_KEY_BYTES]),
            network_id: NetworkId::new(b"net".to_vec()).unwrap(),
            version,
            published_at,
        },
        signature: RecordSignature::new(
            [0; CLASSICAL_SIGNATURE_BYTES],
            Box::new([0; POST_QUANTUM_SIGNATURE_BYTES]),
        ),
    }
    .encode()
}

fn pending(keys: IndexKeys, record: &[u8]) -> PendingStep {
    PendingStep::new(HandleKind::Entry, keys, record.to_vec(), Some(7)).unwrap()
}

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
    let held = handle(3, Some(pending(BOTH, &signed(1))));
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
    let first = handle(1, Some(pending(BOTH, &signed(1))));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let second = handle(2, Some(pending(FULL_ONLY, &signed(2))));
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
    let first = handle(1, Some(pending(BOTH, &signed(1))));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let resigned = handle(1, Some(pending(BOTH, &signed(2))));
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
    let first = handle(1, Some(pending(BOTH, &signed(1))));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let half = handle(1, Some(pending(FULL_ONLY, &signed(1))));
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

#[test]
fn a_pending_step_needs_a_key_and_one_record_whose_time_can_be_read() {
    let malformed = Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed));
    let step =
        |keys, record: Vec<u8>| PendingStep::new(HandleKind::Entry, keys, record, None).err();

    assert_eq!(step(IndexKeys::NONE, signed(1)), malformed);
    assert_eq!(step(BOTH, b"signed once".to_vec()), malformed);
    assert_eq!(step(BOTH, signed(1)), None);
}

#[test]
fn a_pending_step_whose_record_is_of_another_kind_is_refused() {
    let malformed = Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed));

    assert_eq!(
        PendingStep::new(HandleKind::Withdrawal, BOTH, signed(1), None).err(),
        malformed
    );
    assert_eq!(
        PendingStep::new(HandleKind::Entry, BOTH, withdrawn(1), None).err(),
        malformed
    );
    assert!(PendingStep::new(HandleKind::Withdrawal, BOTH, withdrawn(1), None).is_ok());
}

#[test]
fn a_pending_step_reads_the_published_at_of_its_record_once_and_keeps_it_for_the_rest_of_the_step()
{
    let step = PendingStep::new(HandleKind::Entry, BOTH, signed(1), None).unwrap();
    assert_eq!(step.published_at(), SIGNED_AT);
    assert_eq!(step.without(FULL_ONLY).unwrap().published_at(), SIGNED_AT);
    assert_eq!(step.clone().renewing().unwrap().published_at(), SIGNED_AT);
    let later = record(HandleKind::Entry, 2, SIGNED_AT + 7);
    let other = PendingStep::new(HandleKind::Entry, BOTH, later, None).unwrap();
    assert_eq!(other.published_at(), SIGNED_AT + 7);
}

#[test]
fn the_name_of_the_record_is_the_hex_of_the_network_and_reads_back_strictly() {
    let net = network(b"net");
    assert_eq!(record_name(&net), "own.handle.v1.6e6574");
    assert_eq!(network_of("own.handle.v1.6e6574"), Some(net));
    for refused in [
        "own.handle.v1.6E6574",
        "own.handle.v1.6e657",
        "own.handle.v1.",
        "own.handle.v1.zz",
        "own.records.v1",
    ] {
        assert_eq!(network_of(refused), None, "{refused}");
    }
}

#[test]
fn a_damaged_stored_value_is_refused_whole_and_never_rewritten() {
    let profile = Profile::new();
    let net = network(b"net");
    replace(
        &profile.database,
        &net,
        None,
        &handle(1, Some(pending(BOTH, &signed(3)))),
    )
    .unwrap();
    let name = record_name(&net);
    let good = profile.database.get(&name).unwrap().unwrap().to_vec();
    let mut bad_state = good.clone();
    bad_state[2] = 8;
    let mut trailing = good.clone();
    trailing.push(0);
    let truncated = good[..good.len() - 1].to_vec();
    let mut unknown_format = good.clone();
    unknown_format[0] = 2;
    let mut empty_keys = good.clone();
    let keys_at = good.len() - (signed(3).len() + 2 + 9 + 1);
    empty_keys[keys_at] = 0;
    let mut unknown_kind = good.clone();
    unknown_kind[keys_at - 1] = 9;
    let mut extra_key_bit = good.clone();
    extra_key_bit[keys_at] = 7;
    let mut not_canonical = good.clone();
    not_canonical[4] = b'A';
    let mut unreadable_record = good.clone();
    unreadable_record[good.len() - signed(3).len()] = 9;
    let mut unknown_renewal_flag = good.clone();
    unknown_renewal_flag[keys_at - 2] = 2;
    let mut renewal_of_a_withdrawal = good.clone();
    renewal_of_a_withdrawal[keys_at - 2] = 1;
    renewal_of_a_withdrawal[keys_at - 1] = HandleKind::Withdrawal.byte();
    // The record is a withdrawal too, so the refusal is the renewal one and not the kind check.
    renewal_of_a_withdrawal[good.len() - signed(3).len()] = HandleKind::Withdrawal.byte();
    // format, name present, state, name length, "alice", time present and time, version, floor.
    let entries_from_at = 1 + 1 + 1 + 1 + "alice".len() + 1 + 8 + 8 + 8;
    let mut unknown_entries_flag = good.clone();
    unknown_entries_flag[entries_from_at] = 2;
    for damaged in [
        bad_state,
        trailing,
        truncated,
        unknown_format,
        empty_keys,
        extra_key_bit,
        unknown_kind,
        unreadable_record,
        not_canonical,
        unknown_renewal_flag,
        renewal_of_a_withdrawal,
        unknown_entries_flag,
    ] {
        profile.database.put(&name, &damaged).unwrap();
        assert_eq!(
            load(&profile.database, &net).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
        );
        assert_eq!(
            profile.database.get(&name).unwrap().unwrap().to_vec(),
            damaged
        );
    }
}

#[test]
fn a_step_that_moves_the_pending_keys_may_move_the_name_state_and_time_with_it() {
    let profile = Profile::new();
    let first = handle(1, Some(pending(BOTH, &signed(1))));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    let after_a_refusal = OwnHandle::new(
        Some(published("alice", PublicationState::FullHandleOnly)),
        Some(7),
        1,
        Some(pending(FULL_ONLY, &signed(1))),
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
        Some(pending(FULL_ONLY, &signed(1))),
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
fn the_kind_and_the_time_before_of_a_pending_step_load_back_and_a_step_of_another_kind_is_not_a_continuation()
 {
    let profile = Profile::new();
    let first = handle(1, Some(pending(BOTH, &signed(1))));
    replace(&profile.database, &network(b"net"), None, &first).unwrap();
    assert_eq!(
        load(&profile.database, &network(b"net")).unwrap(),
        Some(first.clone())
    );
    let withdrawal =
        PendingStep::new(HandleKind::Withdrawal, FULL_ONLY, withdrawn(1), Some(7)).unwrap();
    let other = handle(1, Some(withdrawal));
    assert_eq!(
        replace(&profile.database, &network(b"net"), Some(&first), &other).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
}

#[test]
fn a_pending_step_without_a_sent_key_keeps_the_rest_of_the_step_and_without_all_of_them_is_over() {
    let step = PendingStep::new(HandleKind::Withdrawal, BOTH, withdrawn(1), Some(7)).unwrap();
    let rest = step.without(FULL_ONLY).expect("the name key is left");
    assert_eq!(
        rest.unsent(),
        IndexKeys {
            full_handle: false,
            name: true
        }
    );
    assert_eq!(rest.kind(), HandleKind::Withdrawal);
    assert_eq!(rest.record(), withdrawn(1));
    assert_eq!(rest.published_before(), Some(7));
    assert!(step.without(BOTH).is_none());
}

const NAME_ONLY: IndexKeys = IndexKeys {
    full_handle: false,
    name: true,
};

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
                let step =
                    PendingStep::new(kind, keys, record(kind, 3, SIGNED_AT), Some(5)).unwrap();
                let own = OwnHandle::new(Some(row("alice", choice, held)), Some(7), 4, Some(step));
                let net = network(&[
                    b'n',
                    u8::try_from(at).unwrap(),
                    kind.byte(),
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
                    assert_eq!(pending.published_before(), Some(5));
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
    let own = OwnHandle::new(None, None, 1, Some(pending(BOTH, &signed(1))));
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
    let first = handle(1, Some(pending(BOTH, &signed(1)))).with_last_published_at(1_800_000_000);
    replace(&profile.database, &net, None, &first).unwrap();
    let loaded = load(&profile.database, &net).unwrap().unwrap();
    assert_eq!(loaded.last_published_at(), 1_800_000_000);
    assert_eq!(loaded, first);
    let not_newer = Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer));
    // A lower time is refused even with progress.
    let lowered = handle(1, Some(pending(FULL_ONLY, &signed(1)))).with_last_published_at(5);
    assert_eq!(
        replace(&profile.database, &net, Some(&first), &lowered).err(),
        not_newer
    );
    // A higher time with no progress of the pending step is refused too.
    let raised_alone =
        handle(1, Some(pending(BOTH, &signed(1)))).with_last_published_at(1_800_000_050);
    assert_eq!(
        replace(&profile.database, &net, Some(&first), &raised_alone).err(),
        not_newer
    );
    // A higher time together with a key that left the pending step is taken.
    let raised =
        handle(1, Some(pending(FULL_ONLY, &signed(1)))).with_last_published_at(1_800_000_050);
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
    let first = handle(1, Some(pending(BOTH, &signed(1)))).with_entries_from(Some(100));
    replace(&profile.database, &net, None, &first).unwrap();
    // The same version with no progress of the step cannot move it, down or up.
    for other in [Some(50), Some(200), None] {
        let moved = handle(1, Some(pending(BOTH, &signed(1)))).with_entries_from(other);
        assert_eq!(
            replace(&profile.database, &net, Some(&first), &moved).err(),
            not_newer
        );
    }
    // A key that left the step moves it with the answer of the node.
    let progressed = handle(1, Some(pending(FULL_ONLY, &signed(1)))).with_entries_from(Some(0));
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
fn a_renewal_step_loads_back_marked_keeps_the_mark_without_a_key_and_is_no_continuation_of_a_plain_one()
 {
    let profile = Profile::new();
    let net = network(b"net");
    let renewal = pending(BOTH, &signed(1)).renewing().unwrap();
    assert!(renewal.is_renewal() && !pending(BOTH, &signed(1)).is_renewal());
    let first = handle(1, Some(renewal.clone()));
    replace(&profile.database, &net, None, &first).unwrap();
    assert_eq!(load(&profile.database, &net).unwrap(), Some(first.clone()));

    let rest = renewal.without(FULL_ONLY).expect("the name key is left");
    assert!(rest.is_renewal());
    let plain = handle(1, Some(pending(FULL_ONLY, &signed(1))));
    assert_eq!(
        replace(&profile.database, &net, Some(&first), &plain).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
}

#[test]
fn a_withdrawal_cannot_be_a_renewal() {
    let withdrawal = PendingStep::new(HandleKind::Withdrawal, BOTH, withdrawn(1), None).unwrap();
    assert_eq!(
        withdrawal.renewing().err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
    );
}
