// SPDX-License-Identifier: AGPL-3.0-only
//! The strict decoding of the stored observation values (ADR 0027 section
//! 2.4: every field is decoded strictly, one byte value per kind and per
//! state; a value that fails is local corruption, never skipped): one refusal
//! per field of the observed set, and of the kind, the answer state and the
//! kind-to-key rule of a notice.

use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::error::ObservationError;
use super::notice::{NoticeAnswer, NoticeAnswerState, OwnDeviceNotice, OwnDeviceNoticeKind};
use super::observed_set::ObservedSet;
use super::tests::{Owner, key_ordered};
use crate::account::ACCOUNT_ID_LEN;
use crate::mothers::device_auth_public_key;
use crate::test_directory::{SEED_V2, TestAccount, device};

/// Where the floor sits.
const FLOOR: usize = 1 + ACCOUNT_ID_LEN;
/// Where the compacted count sits.
const COMPACTED: usize = FLOOR + 8;
/// Where the entry count sits.
const COUNT: usize = COMPACTED + 4;
/// Bytes before the entries: format, account, floor, compacted count, count.
const HEADER: usize = COUNT + 2;
/// Bytes of one entry: key, id, state, mark, `added_at`.
const ENTRY: usize = 33 + 1 + 1 + 1 + 8;
/// Offset of the mark byte in an entry.
const MARK: usize = 35;
/// Offset of the `added_at` in an entry.
const ADDED_AT: usize = 36;

/// A stored set of two keys (one listed, one revoked) and its owner.
fn stored() -> (Owner, ObservedSet, Vec<u8>) {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false), (2, device_auth_public_key(), true)]);
    let bytes = observed.to_bytes();
    (owner, observed, bytes)
}

fn read(owner: &Owner, bytes: &[u8]) -> Result<ObservedSet, ObservationError> {
    ObservedSet::from_bytes(bytes, owner.account.keys().account_id(), None)
}

fn with(bytes: &[u8], index: usize, value: u8) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    copy[index] = value;
    copy
}

#[test]
fn a_stored_observed_set_reads_back_exactly() {
    let (owner, observed, bytes) = stored();
    assert_eq!(bytes.len(), HEADER + 2 * ENTRY + 1);
    assert_eq!(read(&owner, &bytes), Ok(observed));
}

#[test]
fn a_stored_observed_set_with_marks_and_own_key_ids_reads_back_exactly() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let larger = key_ordered(&owner.own, true);
    // Rule (a) marks `larger`; rule (b) adds ids 4 and 6 to the own key's mark.
    let marked = owner
        .observe(
            &owner.list(2, &[(1, owner.own, false), (1, larger, false)]),
            &observed,
        )
        .observed()
        .clone();
    let marked = owner
        .observe(&owner.list(3, &[(4, owner.own, false)]), &marked)
        .observed()
        .clone();
    let marked = owner
        .observe(&owner.list(4, &[(6, owner.own, false)]), &marked)
        .observed()
        .clone();
    let bytes = marked.to_bytes();
    assert_eq!(bytes.len(), HEADER + 2 * ENTRY + 1 + 2);
    assert_eq!(&bytes[bytes.len() - 3..], &[2, 4, 6]);
    // Entries in key order: the own key first, then `larger`.
    assert_eq!(bytes[HEADER + MARK], 0x00);
    assert_eq!(bytes[HEADER + ENTRY + MARK], 0x01);
    assert_eq!(read(&owner, &bytes), Ok(marked));
}

#[test]
fn an_observed_set_with_an_unknown_mark_byte_is_refused() {
    let (owner, _, bytes) = stored();
    for mark in [0x02, 0x10, 0xff] {
        assert_eq!(
            read(&owner, &with(&bytes, HEADER + MARK, mark)),
            Err(ObservationError::InvalidObservedSet)
        );
    }
}

#[test]
fn an_observed_set_whose_own_key_ids_are_not_strictly_ascending_device_ids_is_refused() {
    let (owner, _, bytes) = stored();
    let entries = &bytes[..bytes.len() - 1];
    let mut over_count = vec![128];
    over_count.extend(1..=127u8);
    over_count.push(1);
    for (case, trailer) in [
        ("twice", vec![2, 3, 3]),
        ("descending", vec![2, 4, 3]),
        ("id 0", vec![1, 0]),
        ("id 128", vec![1, 128]),
        ("count above the ids", vec![2, 3]),
        ("count below the ids", vec![1, 3, 4]),
        ("count above 127", over_count),
        ("no count", vec![]),
    ] {
        assert_eq!(
            read(&owner, &[entries, &trailer].concat()),
            Err(ObservationError::InvalidObservedSet),
            "{case}"
        );
    }
    assert!(read(&owner, &[entries, &[2, 3, 4][..]].concat()).is_ok());
}

#[test]
fn an_observed_set_with_another_format_byte_is_refused() {
    let (owner, _, bytes) = stored();
    for format in [0x00, 0x01, 0x03, 0xff] {
        assert_eq!(
            read(&owner, &with(&bytes, 0, format)),
            Err(ObservationError::InvalidObservedSet)
        );
    }
}

#[test]
fn an_observed_set_of_another_account_is_refused() {
    let (_, _, bytes) = stored();
    let stranger = TestAccount::of(SEED_V2);
    assert_eq!(
        ObservedSet::from_bytes(&bytes, stranger.keys().account_id(), None),
        Err(ObservationError::InvalidObservedSet)
    );
}

#[test]
fn an_observed_set_whose_count_disagrees_with_its_length_or_is_out_of_range_is_refused() {
    let (owner, _, bytes) = stored();
    let count_at = COUNT;
    let mut zero = bytes[..HEADER].to_vec();
    zero[count_at..].copy_from_slice(&[0, 0]);
    let one_more = with(&bytes, count_at + 1, 3);
    let over_cap = {
        let mut copy = bytes.clone();
        let count = u16::try_from(MAX_DEVICE_ENTRIES + 1)
            .expect("fits")
            .to_be_bytes();
        copy[count_at..count_at + 2].copy_from_slice(&count);
        copy
    };
    for (case, bytes) in [
        ("zero", zero),
        ("one more", one_more),
        ("over the cap", over_cap),
    ] {
        assert_eq!(
            read(&owner, &bytes),
            Err(ObservationError::InvalidObservedSet),
            "{case}"
        );
    }
}

#[test]
fn an_observed_set_that_is_truncated_or_has_trailing_bytes_is_refused() {
    let (owner, _, bytes) = stored();
    let mut trailing = bytes.clone();
    trailing.push(0);
    for (case, bytes) in [
        ("empty", Vec::new()),
        ("header only part", bytes[..HEADER - 1].to_vec()),
        ("one byte short", bytes[..bytes.len() - 1].to_vec()),
        ("trailing byte", trailing),
    ] {
        assert_eq!(
            read(&owner, &bytes),
            Err(ObservationError::InvalidObservedSet),
            "{case}"
        );
    }
}

#[test]
fn an_observed_set_with_keys_out_of_order_or_twice_is_refused() {
    let (owner, _, bytes) = stored();
    let first = &bytes[HEADER..HEADER + ENTRY];
    let second = &bytes[HEADER + ENTRY..HEADER + 2 * ENTRY];
    let trailer = &bytes[HEADER + 2 * ENTRY..];
    let swapped = [&bytes[..HEADER], second, first, trailer].concat();
    let twice = [&bytes[..HEADER], first, first, trailer].concat();
    assert_eq!(
        read(&owner, &swapped),
        Err(ObservationError::InvalidObservedSet)
    );
    assert_eq!(
        read(&owner, &twice),
        Err(ObservationError::InvalidObservedSet)
    );
}

#[test]
fn an_observed_set_with_a_key_that_is_not_canonical_is_refused() {
    let (owner, _, bytes) = stored();
    // The type byte of the first key, then the top bit of its last byte (a
    // value that is not the canonical form of any point, ADR 0001 section 2.9).
    let wrong_type = with(&bytes, HEADER, 0x06);
    let top_bit = with(&bytes, HEADER + 32, bytes[HEADER + 32] | 0x80);
    assert_eq!(
        read(&owner, &wrong_type),
        Err(ObservationError::InvalidObservedSet)
    );
    assert_eq!(
        read(&owner, &top_bit),
        Err(ObservationError::InvalidObservedSet)
    );
}

#[test]
fn an_observed_set_with_a_device_id_out_of_range_is_refused() {
    let (owner, _, bytes) = stored();
    for device_id in [0, 128, 255] {
        assert_eq!(
            read(&owner, &with(&bytes, HEADER + 33, device_id)),
            Err(ObservationError::InvalidObservedSet)
        );
    }
}

#[test]
fn an_observed_set_with_an_unknown_state_byte_is_refused() {
    let (owner, _, bytes) = stored();
    for state in [0x00, 0x03, 0xff] {
        assert_eq!(
            read(&owner, &with(&bytes, HEADER + 34, state)),
            Err(ObservationError::InvalidObservedSet)
        );
    }
}

#[test]
fn a_stored_floor_count_and_added_at_read_back_and_each_broken_one_is_refused() {
    let (owner, observed, bytes) = stored();
    let mut under_a_floor = bytes.clone();
    under_a_floor[FLOOR..FLOOR + 8].copy_from_slice(&1_u64.to_be_bytes());
    under_a_floor[COMPACTED..COMPACTED + 4].copy_from_slice(&3_u32.to_be_bytes());
    let read_back = read(&owner, &under_a_floor).expect("a set under a floor");
    assert_eq!(read_back.checkpoint().floor, 1);
    assert_eq!(read_back.checkpoint().compacted_count, 3);
    assert_eq!(read_back.to_bytes(), under_a_floor, "one set, one encoding");
    assert_eq!(read(&owner, &bytes), Ok(observed));
    let mut floor_alone = bytes.clone();
    floor_alone[FLOOR..FLOOR + 8].copy_from_slice(&1_u64.to_be_bytes());
    let mut count_alone = bytes.clone();
    count_alone[COMPACTED..COMPACTED + 4].copy_from_slice(&1_u32.to_be_bytes());
    let mut added_at_zero = bytes;
    added_at_zero[HEADER + ADDED_AT..HEADER + ADDED_AT + 8].copy_from_slice(&0_u64.to_be_bytes());
    for (case, broken) in [
        ("a floor with a count of 0", floor_alone),
        ("a count with a floor of 0", count_alone),
        ("an added_at of 0", added_at_zero),
    ] {
        assert_eq!(
            read(&owner, &broken),
            Err(ObservationError::InvalidObservedSet),
            "{case}"
        );
    }
}

#[test]
fn an_observation_full_version_on_a_set_below_the_cap_is_refused() {
    let (owner, _, bytes) = stored();
    assert_eq!(
        ObservedSet::from_bytes(&bytes, owner.account.keys().account_id(), Some(3)),
        Err(ObservationError::InvalidObservedSet)
    );
}

#[test]
fn every_notice_kind_has_one_byte_and_every_other_byte_is_refused() {
    let kinds = [
        OwnDeviceNoticeKind::DeviceAdded,
        OwnDeviceNoticeKind::DeviceAddedAndRemoved,
        OwnDeviceNoticeKind::SiblingRemoved,
        OwnDeviceNoticeKind::ThisDeviceRemoved,
        OwnDeviceNoticeKind::ThisDeviceDisplaced,
        OwnDeviceNoticeKind::ObservationFull,
    ];
    for byte in 0..=u8::MAX {
        let decoded = OwnDeviceNoticeKind::from_byte(byte);
        match kinds.iter().find(|kind| kind.to_byte() == byte) {
            Some(kind) => assert_eq!(decoded, Ok(*kind)),
            None => assert_eq!(decoded, Err(ObservationError::UnknownNoticeKind), "{byte}"),
        }
    }
    let bytes: Vec<u8> = kinds.iter().map(|kind| kind.to_byte()).collect();
    assert_eq!(bytes, vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn every_answer_state_has_one_byte_and_every_other_byte_is_refused() {
    let states = [
        NoticeAnswerState::Pending,
        NoticeAnswerState::Mine,
        NoticeAnswerState::NotMine,
    ];
    for byte in 0..=u8::MAX {
        let decoded = NoticeAnswerState::from_byte(byte);
        match states.iter().find(|state| state.to_byte() == byte) {
            Some(state) => assert_eq!(decoded, Ok(*state)),
            None => assert_eq!(decoded, Err(ObservationError::UnknownAnswerState), "{byte}"),
        }
    }
    assert_eq!(NoticeAnswer::Mine.state(), NoticeAnswerState::Mine);
    assert_eq!(NoticeAnswer::NotMine.state(), NoticeAnswerState::NotMine);
}

#[test]
fn a_notice_names_a_key_exactly_when_its_kind_does() {
    let key = Some((device(2), device_auth_public_key()));
    assert_eq!(
        OwnDeviceNotice::new(OwnDeviceNoticeKind::ObservationFull, key),
        Err(ObservationError::NoticeKeyMismatch)
    );
    assert_eq!(
        OwnDeviceNotice::new(OwnDeviceNoticeKind::SiblingRemoved, None),
        Err(ObservationError::NoticeKeyMismatch)
    );
    let named = OwnDeviceNotice::new(OwnDeviceNoticeKind::SiblingRemoved, key).expect("keyed");
    assert_eq!(named.key(), key);
    let full = OwnDeviceNotice::new(OwnDeviceNoticeKind::ObservationFull, None).expect("full");
    assert_eq!(full.key(), None);
    assert_eq!(
        OwnDeviceNotice::new(OwnDeviceNoticeKind::DeviceAddedAndRemoved, None),
        Err(ObservationError::NoticeKeyMismatch),
        "the aggregate form has its own constructor"
    );
}

#[test]
fn an_aggregate_notice_names_no_key_and_counts_one_or_more_keys() {
    assert_eq!(
        OwnDeviceNotice::aggregate(0),
        Err(ObservationError::NoticeKeyMismatch)
    );
    let aggregate = OwnDeviceNotice::aggregate(2).expect("two keys");
    assert_eq!(aggregate.kind(), OwnDeviceNoticeKind::DeviceAddedAndRemoved);
    assert_eq!(aggregate.key(), None);
    assert_eq!(aggregate.removed_count(), Some(2));
    let keyed = OwnDeviceNotice::new(
        OwnDeviceNoticeKind::DeviceAddedAndRemoved,
        Some((device(2), device_auth_public_key())),
    )
    .expect("keyed");
    assert_eq!(keyed.removed_count(), None);
}
