// SPDX-License-Identifier: AGPL-3.0-only
//! The retired one-time prekeys of a replaced batch (exits O1 and O2): the
//! strict record, the stamps, and the wipe at open 30 days after the finish. A
//! real profile on disk, real sealed private keys, and the open of the
//! application with a wall clock the test sets.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::prekeys::{MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID};
use pigeon_platform::clock::ManualClock;
use pigeon_store::prekey_ids::UsedPrekeyIds;

use super::{
    FORMAT, KEEP_SECONDS, NOT_YET_PUBLISHED, RETIRED_RECORD_NAME, Retired, RetiredList,
    StoredRetired, WipedDevice,
};
use crate::profile::{
    ProfileError,
    pending_publication::{
        first_refusal::FirstRefusal,
        tests::{Disk, disk, publication},
    },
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
    StoredRetired::encoded(&list_of(entries)).unwrap().unwrap()
}

/// A profile that kept a publication (two one-time keys held) and retired both
/// of its keys at `stamp`.
fn retired_at(stamp: u64) -> (Disk, Vec<u32>) {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();
    let ids = sorted(disk.profile.held_one_time_prekey_ids().unwrap());
    let entries: Vec<(u32, u64)> = ids.iter().map(|&id| (id, stamp)).collect();
    disk.profile
        .database
        .put(RETIRED_RECORD_NAME, &record_of(&entries))
        .unwrap();
    (disk, ids)
}

fn stored_list(disk: &Disk) -> Option<RetiredList> {
    disk.profile
        .database
        .get(RETIRED_RECORD_NAME)
        .unwrap()
        .map(|record| RetiredList::decode(&record).unwrap())
}

fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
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

fn entry_bytes(id: u32, stamp: u64) -> Vec<u8> {
    [&id.to_be_bytes()[..], &stamp.to_be_bytes()].concat()
}

#[test]
fn a_damaged_record_is_refused_and_never_read_as_no_record() {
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
    let over_cap = u16::try_from(MAX_HELD_ONE_TIME_PREKEYS + 1).unwrap();
    let mut count_over_cap = [1].to_vec();
    count_over_cap.extend_from_slice(&over_cap.to_be_bytes());
    for id in 1..=u32::from(over_cap) {
        count_over_cap.extend_from_slice(&entry_bytes(id, 1));
    }

    for (case, record) in [
        ("wrong format", wrong_format),
        ("one byte more", one_more_byte),
        ("one byte short", one_byte_short),
        ("unsorted ids", unsorted),
        ("a repeated id", repeated),
        ("id 0", id_zero),
        ("id above the largest", id_above_the_largest),
        ("count 0", vec![1, 0, 0]),
        ("count over the cap", count_over_cap),
        ("empty", Vec::new()),
    ] {
        assert!(
            matches!(
                RetiredList::decode(&record),
                Err(ProfileError::RetiredPrekeysMalformed)
            ),
            "{case}"
        );
    }
}

#[test]
fn a_list_at_the_cap_is_written_and_one_above_it_is_not() {
    let at_cap: Vec<(u32, u64)> = (1..=100).map(|id| (id, 1)).collect();
    let above: Vec<(u32, u64)> = (1..=101).map(|id| (id, 1)).collect();

    assert!(StoredRetired::encoded(&list_of(&at_cap)).is_ok());
    assert!(matches!(
        StoredRetired::encoded(&list_of(&above)),
        Err(ProfileError::RetiredPrekeysMalformed)
    ));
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
    assert!(matches!(
        RetiredList::parse(&above),
        Err(ProfileError::RetiredPrekeysMalformed)
    ));
    assert!(matches!(
        RetiredList::decode(&above),
        Err(ProfileError::RetiredPrekeysMalformed)
    ));
}

#[test]
fn a_due_list_that_no_held_set_backs_is_removed_at_open() {
    let disk = disk();
    // A list with a due id, in a profile that kept no private prekey at all.
    disk.profile
        .database
        .put(RETIRED_RECORD_NAME, &record_of(&[(5, FINISHED_AT)]))
        .unwrap();
    assert!(stored_list(&disk).is_some(), "the list is there before");

    let disk = disk
        .reopened_at(ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS))
        .unwrap();

    assert_eq!(stored_list(&disk), None, "the list goes with its keys");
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
fn a_finish_stamps_only_the_ids_at_stamp_0() {
    let list = list_of(&[(4, 17), (10, 0)]);

    assert_eq!(
        list.stamped(FINISHED_AT, &[4, 10]),
        list_of(&[(4, 17), (10, FINISHED_AT)])
    );
}

#[test]
fn every_write_keeps_only_the_ids_the_set_holds() {
    let list = list_of(&[(4, 17), (10, 0)]);

    assert_eq!(
        list.with_added(&[12], &[10, 12]),
        list_of(&[(10, 0), (12, 0)])
    );
    assert_eq!(list.stamped(FINISHED_AT, &[4]), list_of(&[(4, 17)]));
}

#[test]
fn the_next_wipe_is_thirty_days_after_the_earliest_stamp() {
    let list = list_of(&[(4, FINISHED_AT + 10), (7, 0), (10, FINISHED_AT)]);

    assert_eq!(list.next_wipe_at(), Some(FINISHED_AT + KEEP_SECONDS));
    assert_eq!(list_of(&[(7, 0)]).next_wipe_at(), None);
}

#[test]
fn retired_keys_are_kept_until_30_days_after_the_finish_and_wiped_then() {
    let (disk, ids) = retired_at(FINISHED_AT);

    let disk = disk
        .reopened_at(ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS - 1))
        .unwrap();

    assert_eq!(
        sorted(disk.profile.held_one_time_prekey_ids().unwrap()),
        sorted(ids.clone()),
        "kept one second before the 30 days"
    );
    assert_eq!(stored_list(&disk).unwrap().entries().len(), 2);

    let disk = disk
        .reopened_at(ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS))
        .unwrap();

    assert!(
        disk.profile.held_one_time_prekey_ids().unwrap().is_empty(),
        "the private halves are wiped at the 30 days"
    );
    assert_eq!(stored_list(&disk), None, "the list is gone");
}

#[test]
fn a_retired_id_at_stamp_0_is_kept_and_the_finish_stamps_it_now() {
    let (disk, ids) = retired_at(NOT_YET_PUBLISHED);

    let disk = disk
        .reopened_at(ManualClock::at_unix_secs(FINISHED_AT + 31 * 86_400))
        .unwrap();

    assert_eq!(
        sorted(disk.profile.held_one_time_prekey_ids().unwrap()),
        sorted(ids)
    );
    let waiting = stored_list(&disk).unwrap();
    assert!(
        waiting
            .entries()
            .iter()
            .all(|entry| entry.stamp == NOT_YET_PUBLISHED),
        "nothing is stamped before the finish: {waiting:?}"
    );

    disk.profile.finish_publication(FINISHED_AT).unwrap();

    let stamped = stored_list(&disk).unwrap();
    assert_eq!(stamped.entries().len(), 2);
    assert!(
        stamped
            .entries()
            .iter()
            .all(|entry| entry.stamp == FINISHED_AT),
        "the finish stamps its time: {stamped:?}"
    );
}

#[test]
fn a_wiped_id_is_never_drawn_again() {
    let (disk, ids) = retired_at(FINISHED_AT);

    let disk = disk
        .reopened_at(ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS))
        .unwrap();

    assert!(
        disk.profile.held_one_time_prekey_ids().unwrap().is_empty(),
        "the retired keys are wiped"
    );
    let used = disk.profile.used_prekey_ids().unwrap();
    for id in &ids {
        assert!(used.contains(*id), "the wiped id {id} stays a used id");
    }
}

#[test]
fn a_wiped_id_whose_used_record_was_lost_is_still_recorded_used() {
    let (disk, ids) = retired_at(FINISHED_AT);
    // The used record of each id is gone (damage, or a profile made before the
    // records existed): the open makes every held id a used id before the wipe.
    for id in &ids {
        disk.profile
            .database
            .delete(&format!("prekey.used.v1.{id:06x}"))
            .unwrap();
    }
    let lost = UsedPrekeyIds::load(&disk.profile.database).unwrap();
    assert!(
        ids.iter().all(|id| !lost.contains(*id)),
        "the test removed the used records"
    );

    let disk = disk
        .reopened_at(ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS))
        .unwrap();

    assert!(
        disk.profile.held_one_time_prekey_ids().unwrap().is_empty(),
        "the retired keys are wiped"
    );
    let used = UsedPrekeyIds::load(&disk.profile.database).unwrap();
    for id in &ids {
        assert!(used.contains(*id), "the wiped id {id} was recorded used");
    }
}

#[test]
fn a_clock_set_back_wipes_and_moves_nothing() {
    let (disk, ids) = retired_at(FINISHED_AT);

    // More than 30 days before the stamp: only the order of the two times
    // tells it from a clock 30 days after.
    let disk = disk
        .reopened_at(ManualClock::at_unix_secs(
            FINISHED_AT - KEEP_SECONDS - 86_400,
        ))
        .unwrap();

    assert_eq!(
        sorted(disk.profile.held_one_time_prekey_ids().unwrap()),
        sorted(ids),
        "nothing is wiped"
    );
    assert_eq!(stored_list(&disk).unwrap().entries().len(), 2);
    let refused = FirstRefusal { at: FINISHED_AT };
    assert!(
        !refused.allows_move_at(FINISHED_AT - 2 * 86_400),
        "nothing moves"
    );
}

/// A clock at exactly 1970 is the time 0, at which no stamp is due; one before
/// 1970 gives no time. Either way nothing is wiped, the list is kept as it was
/// and the open goes on. Kills: a due test that wipes at 0, a clock before 1970
/// read as 0 that rewrites the list, a failed open.
#[test]
fn a_clock_at_1970_or_before_wipes_nothing_keeps_the_list_and_the_open_goes_on() {
    let before_1970 = ManualClock::at(UNIX_EPOCH - Duration::from_secs(1));
    let at_1970 = ManualClock::at_unix_secs(0);
    for (name, clock) in [("at 1970", at_1970), ("before 1970", before_1970)] {
        let (disk, ids) = retired_at(1);
        let list = stored_list(&disk);

        let disk = disk.reopened_at(clock).unwrap();

        assert_eq!(
            sorted(disk.profile.held_one_time_prekey_ids().unwrap()),
            sorted(ids),
            "{name}: nothing is wiped"
        );
        assert_eq!(stored_list(&disk), list, "{name}: the list is kept");
    }
}

#[test]
fn a_damaged_list_fails_the_open_typed_and_leaves_every_file_as_it_was() {
    let (disk, _ids) = retired_at(FINISHED_AT);
    disk.profile
        .database
        .put(RETIRED_RECORD_NAME, &[1, 0, 1])
        .unwrap();
    let path = disk.path();
    let files_before = files_beside(&path);

    let (_directory, opened) =
        disk.reopen_keeping_the_files(ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS));

    let Err(error) = opened else {
        panic!("a damaged list opened");
    };
    assert!(
        matches!(error, ProfileError::RetiredPrekeysMalformed),
        "{error}"
    );
    assert!(!files_before.is_empty(), "the key file is there");
    assert_eq!(
        files_beside(&path),
        files_before,
        "the key files are as they were"
    );
}

/// The name and bytes of every key file of the profile: the files named after
/// the database with a suffix (`profile.db.rootkey` and its locators), but the
/// lock sidecar. The database and its journal (`profile.db-journal`) are not.
fn files_beside(database: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let directory = database.parent().unwrap();
    let prefix = format!("{}.", database.file_name().unwrap().to_string_lossy());
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.starts_with(&prefix)
                && std::path::Path::new(name)
                    .extension()
                    .is_none_or(|extension| extension != "lock")
        })
        .map(|name| {
            let bytes = std::fs::read(directory.join(&name)).unwrap();
            (name, bytes)
        })
        .collect();
    files.sort();
    files
}

trait NotDebug<Marker> {
    fn proven() {}
}
impl<T: ?Sized> NotDebug<()> for T {}
impl<T: ?Sized + core::fmt::Debug> NotDebug<u8> for T {}

trait NotDisplay<Marker> {
    fn proven() {}
}
impl<T: ?Sized> NotDisplay<()> for T {}
impl<T: ?Sized + core::fmt::Display> NotDisplay<u8> for T {}

#[test]
fn the_device_of_a_wipe_cannot_be_formatted() {
    // It holds the root key: no `Debug` or `Display` may reach it.
    <WipedDevice<'_> as NotDebug<_>>::proven();
    <WipedDevice<'_> as NotDisplay<_>>::proven();
}
