// SPDX-License-Identifier: AGPL-3.0-only
//! The strict decoding of the notices record (ADR 0027 section 2.4: every
//! field decoded strictly; a record that fails is local corruption, never
//! skipped): one refusal per field, and one per rule between the notices.
//! Real device keys; the record holds no secret.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswerState, OwnDeviceNotice, OwnDeviceNoticeKind,
};

use super::codec::{MAX_NOTICES, Notices};
use super::{ChangeId, NoticeId, StoredNotice};
use crate::error::{OwnDeviceError, StoreError};

/// Bytes before the notices: format, next notice id, next change id, count.
const HEADER: usize = 1 + 8 + 8 + 4;
/// Offsets inside one notice.
const NOTICE_ID: usize = 0;
const CHANGE_ID: usize = 8;
const KIND: usize = 16;
const ANSWER: usize = 16 + 1 + 8 + 8;
const SUBJECT: usize = ANSWER + 1;
const DEVICE_ID: usize = SUBJECT + 1;
const KEY: usize = DEVICE_ID + 1;
/// Bytes of a notice that names a key.
const KEYED: usize = KEY + 33;
/// Bytes of a notice that names nothing.
const BARE: usize = SUBJECT + 1;
/// Bytes of the aggregate notice: the subject byte and a four-byte count.
const AGGREGATE: usize = SUBJECT + 1 + 4;

fn keyed(notice_id: u64, change_id: u64, kind: OwnDeviceNoticeKind) -> StoredNotice {
    let key = DeviceAuthKey::generate_for_tests()
        .expect("key")
        .public_key()
        .expect("public");
    let device_id = DeviceId::new(2).expect("id");
    StoredNotice {
        notice_id: NoticeId(notice_id),
        change_id: ChangeId(change_id),
        notice: OwnDeviceNotice::new(kind, Some((device_id, key))).expect("keyed"),
        list_version: 7,
        raised_at_unix_seconds: 1_700_000_000,
        answer: NoticeAnswerState::Pending,
    }
}

fn full(notice_id: u64, change_id: u64) -> StoredNotice {
    StoredNotice {
        notice_id: NoticeId(notice_id),
        change_id: ChangeId(change_id),
        notice: OwnDeviceNotice::new(OwnDeviceNoticeKind::ObservationFull, None).expect("full"),
        list_version: 9,
        raised_at_unix_seconds: 1_700_000_001,
        answer: NoticeAnswerState::Pending,
    }
}

/// Two keyed notices of change 1, then the `ObservationFull` record of change 2.
fn record() -> (Notices, Vec<u8>) {
    let notices = Notices {
        next_notice_id: 4,
        next_change_id: 3,
        stored: vec![
            keyed(1, 1, OwnDeviceNoticeKind::DeviceAdded),
            keyed(2, 1, OwnDeviceNoticeKind::ThisDeviceDisplaced),
            full(3, 2),
        ],
    };
    let bytes = notices.encode();
    (notices, bytes)
}

fn with(bytes: &[u8], index: usize, value: u8) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    copy[index] = value;
    copy
}

fn refused(bytes: &[u8]) -> bool {
    Notices::decode(bytes)
        == Err(StoreError::OwnDevice(
            OwnDeviceError::OwnDeviceNoticesMalformed,
        ))
}

#[test]
fn a_notices_record_reads_back_exactly() {
    let (notices, bytes) = record();
    assert_eq!(bytes.len(), HEADER + 2 * KEYED + BARE);
    assert_eq!(Notices::decode(&bytes), Ok(notices));
}

#[test]
fn a_notices_record_with_another_format_byte_is_refused() {
    let (_, bytes) = record();
    assert!(
        [0x00, 0x01, 0x03, 0xff]
            .iter()
            .all(|format| refused(&with(&bytes, 0, *format)))
    );
}

#[test]
fn a_notices_record_whose_count_is_zero_too_large_or_wrong_is_refused() {
    let (_, bytes) = record();
    let count_at = 1 + 8 + 8;
    let set_count = |count: u32| {
        let mut copy = bytes.clone();
        copy[count_at..count_at + 4].copy_from_slice(&count.to_be_bytes());
        copy
    };
    let over = u32::try_from(MAX_NOTICES + 1).expect("fits");
    let mut zero = set_count(0);
    zero.truncate(HEADER);
    let never_held = Notices {
        next_notice_id: 1,
        next_change_id: 1,
        stored: Vec::new(),
    };
    assert!(
        refused(&never_held.encode()),
        "empty and never held a notice"
    );
    let emptied = Notices {
        next_notice_id: 4,
        next_change_id: 3,
        stored: Vec::new(),
    };
    assert_eq!(
        Notices::decode(&zero),
        Ok(emptied),
        "emptied by a deletion: the next ids go on"
    );
    assert!(refused(&set_count(over)));
    assert!(refused(&set_count(2)), "fewer than stored: trailing bytes");
    assert!(refused(&set_count(4)), "more than stored: truncated");
}

#[test]
fn a_truncated_notices_record_or_one_with_trailing_bytes_is_refused() {
    let (_, bytes) = record();
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(refused(&[]));
    assert!(refused(&bytes[..HEADER - 1]));
    assert!(refused(&bytes[..bytes.len() - 1]));
    assert!(refused(&trailing));
}

#[test]
fn notice_ids_out_of_order_zero_or_not_below_the_next_id_are_refused() {
    let (notices, bytes) = record();
    let second = HEADER + KEYED + NOTICE_ID + 7;
    assert!(refused(&with(&bytes, second, 1)), "repeats the first id");
    assert!(refused(&with(&bytes, HEADER + NOTICE_ID + 7, 0)), "zero");
    let below_next = Notices {
        next_notice_id: 3,
        ..notices
    };
    assert!(refused(&below_next.encode()), "an id at the next id");
}

#[test]
fn change_ids_zero_or_not_below_the_next_change_id_are_refused() {
    let (notices, bytes) = record();
    assert!(refused(&with(&bytes, HEADER + CHANGE_ID + 7, 0)));
    let below_next = Notices {
        next_change_id: 2,
        ..notices
    };
    assert!(refused(&below_next.encode()));
}

#[test]
fn an_unknown_kind_byte_is_refused() {
    let (_, bytes) = record();
    assert!(
        [0x00, 0x07, 0xff]
            .iter()
            .all(|kind| refused(&with(&bytes, HEADER + KIND, *kind)))
    );
}

#[test]
fn a_kind_that_disagrees_with_the_presence_of_a_key_is_refused() {
    let (_, bytes) = record();
    let full_at = HEADER + 2 * KEYED;
    // A keyed kind on the record that has no key, and the full kind on a
    // record that has one: both shift every later field.
    assert!(refused(&with(
        &bytes,
        full_at + KIND,
        OwnDeviceNoticeKind::DeviceAdded.to_byte()
    )));
    assert!(refused(&with(
        &bytes,
        HEADER + KIND,
        OwnDeviceNoticeKind::ObservationFull.to_byte()
    )));
}

#[test]
fn an_unknown_answer_state_byte_is_refused() {
    let (_, bytes) = record();
    assert!(
        [0x00, 0x04, 0xff]
            .iter()
            .all(|state| refused(&with(&bytes, HEADER + ANSWER, *state)))
    );
}

#[test]
fn a_device_id_out_of_range_is_refused() {
    let (_, bytes) = record();
    assert!([0, 128, 255].iter().all(|device_id| refused(&with(
        &bytes,
        HEADER + DEVICE_ID,
        *device_id
    ))));
}

#[test]
fn a_device_key_that_is_not_canonical_is_refused() {
    let (_, bytes) = record();
    let last = HEADER + KEY + 32;
    assert!(refused(&with(&bytes, HEADER + KEY, 0x06)), "type byte");
    assert!(refused(&with(&bytes, last, bytes[last] | 0x80)), "bit 255");
}

#[test]
fn a_subject_byte_that_disagrees_with_the_kind_is_refused() {
    let (_, bytes) = record();
    let full_at = HEADER + 2 * KEYED;
    for subject in [0x02, 0x03, 0xff] {
        assert!(
            refused(&with(&bytes, HEADER + SUBJECT, subject)),
            "{subject}"
        );
    }
    assert!(
        refused(&with(&bytes, full_at + SUBJECT, 0x02)),
        "a count on ObservationFull"
    );
}

fn aggregate(notice_id: u64, change_id: u64, count: u32) -> StoredNotice {
    StoredNotice {
        notice_id: NoticeId(notice_id),
        change_id: ChangeId(change_id),
        notice: OwnDeviceNotice::aggregate(count).expect("one or more"),
        list_version: 9,
        raised_at_unix_seconds: 1_700_000_002,
        answer: NoticeAnswerState::Pending,
    }
}

#[test]
fn the_aggregate_notice_reads_back_and_a_count_of_zero_or_a_second_one_is_refused() {
    let one = Notices {
        next_notice_id: 2,
        next_change_id: 2,
        stored: vec![aggregate(1, 1, 3)],
    };
    let bytes = one.encode();
    assert_eq!(bytes.len(), HEADER + AGGREGATE);
    let decoded = Notices::decode(&bytes).expect("decodes");
    assert_eq!(decoded.stored[0].removed_count(), Some(3));
    assert_eq!(decoded.stored[0].notice().key(), None);
    let mut zero = bytes.clone();
    zero[HEADER + SUBJECT + 1..HEADER + AGGREGATE].copy_from_slice(&0_u32.to_be_bytes());
    assert!(refused(&zero), "a count of 0");
    assert!(
        refused(&with(
            &bytes,
            HEADER + KIND,
            OwnDeviceNoticeKind::SiblingRemoved.to_byte()
        )),
        "a count on another kind"
    );
    let two = Notices {
        next_notice_id: 3,
        next_change_id: 3,
        stored: vec![aggregate(1, 1, 3), aggregate(2, 2, 1)],
    };
    assert!(refused(&two.encode()));
}

#[test]
fn a_second_observation_full_record_is_refused() {
    let notices = Notices {
        next_notice_id: 3,
        next_change_id: 3,
        stored: vec![full(1, 1), full(2, 2)],
    };
    assert!(refused(&notices.encode()));
}

#[test]
fn two_answer_states_in_one_change_are_refused() {
    let (mut notices, _) = record();
    notices.stored[1].answer = NoticeAnswerState::Mine;
    assert!(refused(&notices.encode()));
}

#[test]
fn a_notices_record_holds_3_199_notices_and_no_more() {
    assert_eq!(MAX_NOTICES, 3 * 1_024 + 125 + 1 + 1);
    let at_the_bound = |count: u64| Notices {
        next_notice_id: count + 1,
        next_change_id: 2,
        stored: (1..=count)
            .map(|notice_id| keyed(notice_id, 1, OwnDeviceNoticeKind::DeviceAdded))
            .collect(),
    };
    let bound = u64::try_from(MAX_NOTICES).expect("fits");
    let full = at_the_bound(bound);
    assert_eq!(Notices::decode(&full.encode()), Ok(full));
    assert!(refused(&at_the_bound(bound + 1).encode()));
}

#[test]
fn the_answer_states_of_many_changes_are_checked_per_change() {
    // One state per change, many changes: accepted; one change with two
    // states among them: refused.
    let mut notices = Notices {
        next_notice_id: 2_001,
        next_change_id: 1_001,
        stored: (1..=2_000)
            .map(|notice_id| {
                let mut stored = keyed(
                    notice_id,
                    notice_id.div_ceil(2),
                    OwnDeviceNoticeKind::DeviceAdded,
                );
                if notice_id.div_ceil(2) % 2 == 0 {
                    stored.answer = NoticeAnswerState::Mine;
                }
                stored
            })
            .collect(),
    };
    assert_eq!(Notices::decode(&notices.encode()), Ok(notices.clone()));
    notices.stored[1_999].answer = NoticeAnswerState::NotMine;
    assert!(refused(&notices.encode()));
}
