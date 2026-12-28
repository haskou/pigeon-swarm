// SPDX-License-Identifier: AGPL-3.0-only
//! The retired one-time prekeys: the frozen layout, the strict reader and its
//! canonical gate, the stamps, the merge, the pruning to the held set and the
//! time a key is due. Bytes and values only.

use pigeon_crypto::prekeys::{MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID};

use super::{
    FORMAT, KEEP_SECONDS, LayoutError, NOT_YET_PUBLISHED, Retired, RetiredError, RetiredList,
};

/// The Unix time of the finish of a replacing batch in these tests (2026).
const FINISHED_AT: u64 = 1_790_000_000;

fn list_of(entries: &[(u32, u64)]) -> RetiredList {
    RetiredList {
        entries: entries
            .iter()
            .map(|&(id, stamp)| Retired { id, stamp })
            .collect(),
    }
}

fn record_of(entries: &[(u32, u64)]) -> Vec<u8> {
    list_of(entries).encode().unwrap()
}

fn entry_bytes(id: u32, stamp: u64) -> Vec<u8> {
    [&id.to_be_bytes()[..], &stamp.to_be_bytes()].concat()
}

#[test]
fn the_keys_are_kept_thirty_days_and_stamp_0_is_not_yet_published() {
    assert_eq!(KEEP_SECONDS, 30 * 86_400);
    assert_eq!(NOT_YET_PUBLISHED, 0);
}

#[test]
fn a_record_reads_back_as_the_list_that_was_written() {
    let record = record_of(&[(1, 0), (7, FINISHED_AT), (MAX_PREKEY_ID, 5)]);

    assert_eq!(
        record,
        [
            &[1, 0, 3][..],
            &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0, 0, 0, 7],
            &FINISHED_AT.to_be_bytes(),
            &[0, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 5],
        ]
        .concat(),
        "format 1, u16 BE count, then u32 BE id and u64 BE stamp per key"
    );
    assert_eq!(
        RetiredList::decode(&record).unwrap(),
        list_of(&[(1, 0), (7, FINISHED_AT), (MAX_PREKEY_ID, 5)])
    );
}

#[test]
fn a_damaged_record_is_refused_with_the_reason_of_the_rule_it_breaks() {
    let valid = record_of(&[(3, 0), (9, FINISHED_AT)]);
    let mut wrong_format = valid.clone();
    wrong_format[0] = 2;
    let mut one_more_byte = valid.clone();
    one_more_byte.push(0);
    let one_byte_short = valid[..valid.len() - 1].to_vec();
    let unsorted = [&[1, 0, 2][..], &entry_bytes(9, 1), &entry_bytes(3, 1)].concat();
    let repeated = [&[1, 0, 2][..], &entry_bytes(9, 1), &entry_bytes(9, 2)].concat();
    let id_zero = [&[1, 0, 1][..], &entry_bytes(0, 1)].concat();
    let id_above_the_largest = [&[1, 0, 1][..], &entry_bytes(MAX_PREKEY_ID + 1, 1)].concat();
    let layout = RetiredError::Layout;

    for (case, record, reason) in [
        (
            "wrong format",
            wrong_format,
            layout(LayoutError::WrongFormat),
        ),
        (
            "one byte more",
            one_more_byte,
            layout(LayoutError::WrongLength),
        ),
        (
            "one byte short",
            one_byte_short,
            layout(LayoutError::WrongLength),
        ),
        ("unsorted ids", unsorted, RetiredError::IdsNotIncreasing),
        ("a repeated id", repeated, RetiredError::IdsNotIncreasing),
        ("id 0", id_zero, RetiredError::IdOutOfRange),
        (
            "id above the largest",
            id_above_the_largest,
            RetiredError::IdOutOfRange,
        ),
        ("count 0", vec![1, 0, 0], layout(LayoutError::WrongLength)),
        ("empty", Vec::new(), layout(LayoutError::WrongLength)),
    ] {
        assert_eq!(RetiredList::decode(&record), Err(reason), "{case}");
    }
    assert!(RetiredList::decode(&valid).is_ok(), "the twin");
}

#[test]
fn a_list_at_the_cap_is_written_and_one_above_it_is_not() {
    let at_cap: Vec<(u32, u64)> = (1..=100).map(|id| (id, 1)).collect();
    let above: Vec<(u32, u64)> = (1..=101).map(|id| (id, 1)).collect();

    assert!(list_of(&at_cap).encode().is_ok());
    assert_eq!(list_of(&above).encode(), Err(RetiredError::TooManyEntries));
}

/// The bytes of a record that claims `count` entries and holds them, ids
/// `1..=count` at stamp 1, written by hand so that a count over the cap can be
/// built (the encoder refuses one).
fn record_of_count(count: usize) -> Vec<u8> {
    let mut record = vec![FORMAT];
    record.extend_from_slice(&u16::try_from(count).unwrap().to_be_bytes());
    for id in 1..=u32::try_from(count).unwrap() {
        record.extend_from_slice(&entry_bytes(id, 1));
    }
    record
}

/// The count of a record is bounded by `MAX_HELD_ONE_TIME_PREKEYS` itself: the
/// parser takes the largest count and refuses the next one by the count alone,
/// before it reads an entry. (`decode` would refuse the longer record at its
/// canonical gate too, so the parser is read directly.)
#[test]
fn a_record_of_exactly_the_cap_is_read_and_one_entry_more_is_refused_by_its_count() {
    let at_cap = record_of_count(MAX_HELD_ONE_TIME_PREKEYS);
    let above = record_of_count(MAX_HELD_ONE_TIME_PREKEYS + 1);

    let parsed = RetiredList::parse(&at_cap).unwrap();
    assert_eq!(parsed.entries().len(), MAX_HELD_ONE_TIME_PREKEYS);
    assert_eq!(RetiredList::decode(&at_cap).unwrap(), parsed);
    assert_eq!(
        RetiredList::parse(&above).err(),
        Some(LayoutError::WrongLength)
    );
    assert_eq!(
        RetiredList::decode(&above),
        Err(RetiredError::Layout(LayoutError::WrongLength))
    );
}

#[test]
fn a_merge_keeps_the_earlier_ids_and_their_stamps_and_adds_new_ones_at_stamp_0() {
    let earlier = list_of(&[(4, FINISHED_AT), (10, 0)]);

    let merged = earlier.with_added(&[2, 4, 8], &[2, 4, 8, 10]);

    assert_eq!(
        merged,
        list_of(&[(2, 0), (4, FINISHED_AT), (8, 0), (10, 0)])
    );
}

#[test]
fn a_stamped_merge_adds_new_ids_at_the_time_and_keeps_the_earlier_stamps() {
    let earlier = list_of(&[(4, 17), (10, 0)]);

    let merged = earlier.with_stamped(&[2, 4, 10], FINISHED_AT, &[2, 4, 10]);

    assert_eq!(
        merged,
        list_of(&[(2, FINISHED_AT), (4, 17), (10, 0)]),
        "an id that was there keeps its stamp, even stamp 0"
    );
}

#[test]
fn a_finish_stamps_only_the_ids_at_stamp_0() {
    let list = list_of(&[(4, 17), (10, 0)]);

    assert_eq!(
        list.stamped(FINISHED_AT, &[4, 10]),
        list_of(&[(4, 17), (10, FINISHED_AT)])
    );
}

#[test]
fn only_a_stamp_later_than_now_is_brought_back_to_it() {
    let list = list_of(&[
        (2, FINISHED_AT + 1),
        (4, 0),
        (7, FINISHED_AT),
        (9, FINISHED_AT - 1),
        (10, u64::MAX),
    ]);

    let brought_back = list_of(&[
        (2, FINISHED_AT),
        (4, 0),
        (7, FINISHED_AT),
        (9, FINISHED_AT - 1),
        (10, FINISHED_AT),
    ]);
    assert_eq!(list.with_no_stamp_after(FINISHED_AT), brought_back);
    assert_eq!(brought_back.with_no_stamp_after(FINISHED_AT), brought_back);
}

#[test]
fn a_key_that_waits_for_its_publication_is_never_later_than_a_clock() {
    let waiting = list_of(&[(4, 0), (10, 0)]);
    for now in [1, FINISHED_AT, u64::MAX] {
        assert_eq!(waiting.with_no_stamp_after(now), waiting, "{now}");
    }
}

#[test]
fn every_write_keeps_only_the_ids_the_set_holds() {
    let list = list_of(&[(4, 17), (10, 0)]);

    assert_eq!(
        list.with_added(&[12], &[10, 12]),
        list_of(&[(10, 0), (12, 0)])
    );
    assert_eq!(list.stamped(FINISHED_AT, &[4]), list_of(&[(4, 17)]));
    assert_eq!(
        list.with_stamped(&[12], 5, &[4, 12]),
        list_of(&[(4, 17), (12, 5)])
    );
    assert_eq!(list.clone().held_only(&[10]), list_of(&[(10, 0)]));
}

#[test]
fn the_next_wipe_is_thirty_days_after_the_earliest_stamp() {
    let list = list_of(&[(4, FINISHED_AT + 10), (7, 0), (10, FINISHED_AT)]);

    assert_eq!(list.next_wipe_at(), Some(FINISHED_AT + KEEP_SECONDS));
    assert_eq!(list_of(&[(7, 0)]).next_wipe_at(), None);
    assert_eq!(
        list_of(&[(7, u64::MAX)]).next_wipe_at(),
        Some(u64::MAX),
        "a stamp whose wipe time overflows saturates"
    );
}

#[test]
fn a_stamped_key_is_due_exactly_thirty_days_after_its_stamp_and_a_stamp_0_never() {
    let list = list_of(&[(4, FINISHED_AT), (7, NOT_YET_PUBLISHED)]);

    assert_eq!(
        list.due_at(FINISHED_AT + KEEP_SECONDS - 1),
        Vec::<u32>::new()
    );
    assert_eq!(list.due_at(FINISHED_AT + KEEP_SECONDS), vec![4]);
    assert_eq!(
        list.due_at(u64::MAX),
        vec![4],
        "an id at stamp 0 is never due, whatever the time"
    );
}

#[test]
fn a_clock_set_back_makes_no_key_due() {
    let list = list_of(&[(4, FINISHED_AT)]);

    assert_eq!(list.due_at(FINISHED_AT - 1), Vec::<u32>::new());
    assert_eq!(list.due_at(0), Vec::<u32>::new());
}

#[test]
fn the_held_ids_without_the_retired_ones_are_the_keys_the_ledger_may_name() {
    let list = list_of(&[(4, 17), (10, 0)]);

    assert_eq!(list.unretired(vec![1, 4, 7, 10, 12]), vec![1, 7, 12]);
    assert!(!list.is_empty());
    assert!(RetiredList::default().is_empty());
}
