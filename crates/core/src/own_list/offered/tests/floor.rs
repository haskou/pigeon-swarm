// SPDX-License-Identifier: AGPL-3.0-only
//! A key that a full list dropped below its floor is revoked by it (ADR 0011
//! section 2.6, point 7.2), judged with the `added_at` the kept list gives the
//! key: the base of the next list accepts it, and a kept list that drops it
//! settles it. A key no list holds, or one that the floor does not cover, is
//! never treated as revoked.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, error::RecordError, identity_records::device_list::DeviceSet,
};

use super::{Entry, Lists, OfferedRefusal, from, keep, next_base, nowhere, sign_entries};
use crate::own_list::{VerifiedJoin, VerifiedOwnList, offered::revoked_by};

/// A `DeviceList` of `version` with the checkpoint `floor` that lists `entries`
/// (key, device id, `added_at`) and nothing else, signed by the account of
/// `lists`.
fn full_list(
    lists: &Lists,
    version: u64,
    floor: u64,
    entries: &[(DeviceAuthPublicKey, u8, u64)],
) -> VerifiedOwnList {
    let entries: Vec<Entry> = entries
        .iter()
        .map(|(key, device_id, added_at)| (*key, *device_id, false, *added_at))
        .collect();
    sign_entries(&lists.account, version, floor, &entries)
}

/// The kept list holds the sibling (first listed at version 1) and the served
/// list, at floor 2, dropped it.
struct Dropped {
    lists: Lists,
    kept: VerifiedOwnList,
    served: VerifiedOwnList,
}

impl Dropped {
    fn new(floor: u64) -> Self {
        let lists = Lists::new();
        let kept = lists.list(2, &lists.both());
        let served = full_list(&lists, 5, floor, &[(lists.this, 1, 1)]);
        Self {
            lists,
            kept,
            served,
        }
    }

    fn join(&self) -> VerifiedJoin {
        let account_id = self.lists.account.account_id().unwrap();
        VerifiedJoin::of(&account_id, &[&self.kept, &self.served]).unwrap()
    }
}

/// The floor covers the version that listed the sibling, so the join drops it
/// and the base needs no tombstone for it: the sibling stays among the revoked
/// keys, which keep the record until a signed list is kept. Kills: an offered
/// key the join does not hold that is refused, or that gets a tombstone.
#[test]
fn an_offered_key_the_floor_dropped_is_revoked_without_a_tombstone() {
    let dropped = Dropped::new(2);
    let sibling = dropped.lists.sibling;

    let base = next_base(
        &dropped.join(),
        &[sibling],
        None,
        from(dropped.kept.devices()),
    )
    .unwrap();

    assert_eq!(base.revoked(), [sibling]);
    assert_eq!(base.tombstones(), []);
    assert_eq!(
        base.devices().added_at(&sibling),
        None,
        "the join dropped it"
    );
}

/// A floor at the version that listed the key does not cover it: the join
/// still holds the key and the base gives it a tombstone. Kills: a floor that
/// covers its own version (`<=` for `<`).
#[test]
fn a_floor_that_does_not_cover_the_offered_key_leaves_it_to_its_tombstone() {
    let dropped = Dropped::new(1);
    let sibling = dropped.lists.sibling;

    let base = next_base(
        &dropped.join(),
        &[sibling],
        None,
        from(dropped.kept.devices()),
    )
    .unwrap();

    assert_eq!(base.revoked(), [sibling]);
    assert_eq!(base.tombstones(), [sibling]);
    assert!(base.devices().added_at(&sibling).is_some());
}

/// A key that no list of the join holds and that the kept list does not know
/// is refused even when the join has a floor. Kills: any floor that revokes an
/// unknown key.
#[test]
fn a_key_no_list_holds_is_not_revoked_by_the_floor() {
    let dropped = Dropped::new(2);

    assert_eq!(
        next_base(
            &dropped.join(),
            &[super::new_key()],
            None,
            from(dropped.kept.devices())
        ),
        Err(RecordError::UnknownDevice)
    );
    assert_eq!(
        next_base(&dropped.join(), &[dropped.lists.sibling], None, nowhere),
        Err(RecordError::UnknownDevice),
        "no kept list gives the key an `added_at`"
    );
}

/// The `added_at` the kept list gives the key is compared with the floor: a
/// key first listed at or above the floor is not covered. Kills: the floor
/// compared with another version, an `added_at` taken from the wrong list.
#[test]
fn a_key_first_listed_above_the_floor_is_not_revoked_by_it() {
    let dropped = Dropped::new(2);
    let sibling = dropped.lists.sibling;
    let late = full_list(
        &dropped.lists,
        6,
        0,
        &[(dropped.lists.this, 1, 1), (sibling, 2, 5)],
    );

    assert_eq!(
        next_base(&dropped.join(), &[sibling], None, from(late.devices())),
        Err(RecordError::UnknownDevice)
    );
}

/// A kept list that dropped the key under its floor settles it, and one that
/// the floor does not cover does not. Kills: `keep` reading the status of the
/// key, an unknown key counted as revoked, a floor compared with the wrong
/// `added_at`.
#[test]
fn a_kept_list_that_dropped_the_key_below_its_floor_settles_it() {
    let dropped = Dropped::new(2);
    let sibling = dropped.lists.sibling;
    let held = dropped.kept.devices();

    let change = keep(&[sibling], None, dropped.served.devices(), from(held)).unwrap();

    assert_eq!(change.settled(), [sibling]);
    assert_eq!(
        keep(&[sibling], None, dropped.served.devices(), nowhere),
        Err(OfferedRefusal::UnrevokedEarlierKey),
        "no list gives the key an `added_at`"
    );
    let low = Dropped::new(1);
    assert_eq!(
        keep(
            &[sibling],
            None,
            low.served.devices(),
            from(low.kept.devices())
        ),
        Err(OfferedRefusal::UnrevokedEarlierKey),
        "the floor does not cover it"
    );
    let unknown: &DeviceSet = dropped.served.devices();
    assert_eq!(
        keep(&[super::new_key()], None, unknown, from(held)),
        Err(OfferedRefusal::UnrevokedEarlierKey),
        "a key no list holds"
    );
}

/// The `added_at` of a key a list dropped comes from whatever other list gives
/// it, and only from a list that names the key: the rule asks the one
/// [`DeviceSet::revokes`] with it. Kills: an `added_at` that is ignored, taken
/// from the dropping list itself, or compared with the wrong floor.
#[test]
fn the_added_at_of_a_dropped_key_comes_from_any_other_list_that_names_it() {
    let dropped = Dropped::new(2);
    let sibling = dropped.lists.sibling;
    let served = dropped.served.devices();
    let late = full_list(
        &dropped.lists,
        6,
        0,
        &[(dropped.lists.this, 1, 1), (sibling, 2, 5)],
    );

    assert!(!revoked_by(served, &sibling, nowhere), "no list names it");
    assert!(
        revoked_by(served, &sibling, from(dropped.kept.devices())),
        "a list that listed it below the floor"
    );
    assert!(
        !revoked_by(served, &sibling, from(late.devices())),
        "a list that listed it above the floor"
    );
    assert!(
        revoked_by(served, &sibling, |key| { (*key == sibling).then_some(1) }),
        "any source of an `added_at` counts"
    );
}
