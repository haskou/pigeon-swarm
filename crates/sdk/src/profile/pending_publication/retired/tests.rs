// SPDX-License-Identifier: AGPL-3.0-only
//! The retired one-time prekeys of a replaced batch (exits O1 and O2) as the
//! profile keeps them: the stored record, the stamps and the wipe 30 days after
//! the finish. A real profile on disk, real sealed private keys, and the open
//! of the application with a wall clock the test sets. The list, its rules and
//! its layout are tested in `pigeon-core`.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_core::registration::retired::{KEEP_SECONDS, NOT_YET_PUBLISHED, RetiredList};
use pigeon_platform::clock::ManualClock;
use pigeon_store::prekey_ids::UsedPrekeyIds;

use super::super::not_formatted::{NotDebug, NotDisplay};
use super::{RETIRED_RECORD_NAME, StoredRetired, WipedDevice};
use crate::profile::{
    ProfileError, StoredRecord,
    pending_publication::{
        first_refusal::FirstRefusal,
        tests::{Disk, disk, publication},
    },
};

/// The Unix time of the finish of a replacing batch in these tests (2026).
const FINISHED_AT: u64 = 1_790_000_000;

fn list_of(entries: &[(u32, u64)]) -> RetiredList {
    let held: Vec<u32> = entries.iter().map(|&(id, _)| id).collect();
    entries
        .iter()
        .fold(RetiredList::default(), |list, &(id, stamp)| {
            list.with_stamped(&[id], stamp, &held)
        })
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

/// The application started again at `clock`, and the step after its reads and
/// refills run: the step is what wipes (`Profile::settle_prekey_custody`).
fn restarted_and_settled(disk: Disk, clock: &ManualClock) -> Disk {
    let disk = disk.reopened_at(clock).unwrap();
    disk.profile
        .settle_prekey_custody(&crate::test_network::network(b"public"), false)
        .unwrap();
    disk
}

fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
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

    let disk = restarted_and_settled(disk, &ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS));

    assert_eq!(stored_list(&disk), None, "the list goes with its keys");
}

#[test]
fn retired_keys_are_kept_until_30_days_after_the_finish_and_wiped_then() {
    let (disk, ids) = retired_at(FINISHED_AT);

    let disk = restarted_and_settled(
        disk,
        &ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS - 1),
    );

    assert_eq!(
        sorted(disk.profile.held_one_time_prekey_ids().unwrap()),
        sorted(ids.clone()),
        "kept one second before the 30 days"
    );
    assert_eq!(stored_list(&disk).unwrap().entries().len(), 2);

    let disk = restarted_and_settled(disk, &ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS));

    assert!(
        disk.profile.held_one_time_prekey_ids().unwrap().is_empty(),
        "the private halves are wiped at the 30 days"
    );
    assert_eq!(stored_list(&disk), None, "the list is gone");
}

#[test]
fn a_retired_id_at_stamp_0_is_kept_and_the_finish_stamps_it_now() {
    let (disk, ids) = retired_at(NOT_YET_PUBLISHED);

    let disk = restarted_and_settled(disk, &ManualClock::at_unix_secs(FINISHED_AT + 31 * 86_400));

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

    let disk = restarted_and_settled(disk, &ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS));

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
    // The used record of each id is gone (damage): the open makes every held id
    // a used id before the wipe.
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

    let disk = restarted_and_settled(disk, &ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS));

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
    let disk = restarted_and_settled(
        disk,
        &ManualClock::at_unix_secs(FINISHED_AT - KEEP_SECONDS - 86_400),
    );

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

        let disk = restarted_and_settled(disk, &clock);

        assert_eq!(
            sorted(disk.profile.held_one_time_prekey_ids().unwrap()),
            sorted(ids),
            "{name}: nothing is wiped"
        );
        assert_eq!(stored_list(&disk), list, "{name}: the list is kept");
    }
}

#[test]
fn a_damaged_list_fails_the_step_typed_and_wipes_nothing() {
    let (disk, ids) = retired_at(FINISHED_AT);
    disk.profile
        .database
        .put(RETIRED_RECORD_NAME, &[1, 0, 1])
        .unwrap();

    let disk = disk
        .reopened_at(&ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS))
        .unwrap();
    let error = disk
        .profile
        .settle_prekey_custody(&crate::test_network::network(b"public"), false)
        .unwrap_err();

    assert!(
        matches!(
            error,
            crate::profile::pending_publication::refill::RefillError::Profile(
                ProfileError::StoredRecordMalformed(StoredRecord::RetiredPrekeys)
            )
        ),
        "{error}"
    );
    assert_eq!(
        sorted(disk.profile.held_one_time_prekey_ids().unwrap()),
        sorted(ids),
        "nothing is wiped"
    );
}

#[test]
fn the_device_of_a_wipe_cannot_be_formatted() {
    // It holds the root key: no `Debug` or `Display` may reach it.
    <WipedDevice<'_> as NotDebug<_>>::proven();
    <WipedDevice<'_> as NotDisplay<_>>::proven();
}
