// SPDX-License-Identifier: AGPL-3.0-only
//! The room rule applied by the store at the real caps (254 for an accepted or own account, 64
//! for a request): the key is listed and its row stored one below the cap, and at the cap nothing
//! is written. The room is a compare-and-swap on the list bytes and the owner state.

use pigeon_core::base_key_list::{BaseKeyOwner, BaseKeysFull};
use pigeon_crypto::local_protection::seed_wrap::SealedSeed;
use pigeon_crypto::mothers;

use super::*;
use crate::error::SessionError;
use crate::test_fixture::Profile;
use crate::{account_binding, correspondents};

/// The fills `1..=count` of [`PAIR`].
fn listed(count: u8) -> Vec<BaseKeyEntry> {
    entries(PAIR, 1..=count)
}

fn accepted(database: &Database) -> Holder {
    let holder = Holder::of(&mothers::seed_a().unwrap());
    correspondents::add_for_a_test(database, &holder.account).unwrap();
    holder
}

fn request() -> Holder {
    Holder::of(&mothers::seed_b().unwrap())
}

/// The list and the row of `key` after a refusal, compared with what was there before.
fn assert_nothing_written(database: &Database, holder: &Holder, before: &[u8], key: &BaseKeyEntry) {
    assert_eq!(
        stored(database, &list_name(holder)).as_deref(),
        Some(before)
    );
    assert_eq!(
        stored(database, &row_name(key)),
        None,
        "no row of the refused key"
    );
}

#[test]
fn an_accepted_account_at_two_hundred_fifty_three_live_entries_lists_the_key_and_stores_its_row() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    plant_listed(database, &holder, &listed(253));
    let key = entry(PAIR, 254);

    let decided = read(database, &holder).unwrap();
    assert_eq!(decided.live(), 253);
    apply(database, decided, &key).unwrap();

    assert_eq!(
        stored(database, &list_name(&holder)),
        Some(layout(&listed(254)))
    );
    assert_eq!(stored(database, &row_name(&key)), Some(vec![1]));
}

#[test]
fn an_accepted_account_at_two_hundred_fifty_four_live_entries_is_refused_and_nothing_is_written() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    let before = layout(&listed(254));
    plant_listed(database, &holder, &listed(254));
    let key = entry(PAIR, 255);

    let decided = read(database, &holder).unwrap();

    assert_eq!(decided.live(), 254);
    assert_eq!(base_key_room(FULL, decided).err(), Some(BaseKeysFull));
    assert_nothing_written(database, &holder, &before, &key);
}

#[test]
fn a_request_at_sixty_three_live_entries_lists_the_key_and_stores_its_row() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = request();
    plant_listed(database, &holder, &listed(63));
    let key = entry(PAIR, 64);

    let decided = read(database, &holder).unwrap();
    assert_eq!(*decided.owner(), BaseKeyOwner::Request(holder.bytes()));
    apply(database, decided, &key).unwrap();

    assert_eq!(
        stored(database, &list_name(&holder)),
        Some(layout(&listed(64)))
    );
    assert_eq!(stored(database, &row_name(&key)), Some(vec![1]));
}

#[test]
fn a_request_at_sixty_four_live_entries_is_refused_and_nothing_is_written() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = request();
    let before = layout(&listed(64));
    plant_listed(database, &holder, &listed(64));
    let key = entry(PAIR, 65);

    let decided = read(database, &holder).unwrap();

    assert_eq!(decided.live(), 64);
    assert_eq!(base_key_room(FULL, decided).err(), Some(BaseKeysFull));
    assert_nothing_written(database, &holder, &before, &key);
}

#[test]
fn the_owner_state_is_read_in_the_transaction_own_before_accepted_before_request() {
    let profile = Profile::new();
    let database = &profile.database;
    let seed = mothers::seed_c().unwrap();
    let own = Holder::of(&seed);
    let sealed = SealedSeed::seal(&seed, &profile.root_key).unwrap();
    account_binding::bind_with_sealed_seed(database, &own.account, &sealed).unwrap();
    let accepted = accepted(database);
    let request = request();

    assert_eq!(
        *read(database, &own).unwrap().owner(),
        BaseKeyOwner::Own(own.bytes())
    );
    assert_eq!(
        *read(database, &accepted).unwrap().owner(),
        BaseKeyOwner::Accepted(accepted.bytes())
    );
    assert_eq!(
        *read(database, &request).unwrap().owner(),
        BaseKeyOwner::Request(request.bytes())
    );
}

#[test]
fn a_missing_list_is_an_empty_one_and_the_first_key_makes_it() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = request();
    let key = entry(PAIR, 1);

    let decided = read(database, &holder).unwrap();
    assert_eq!((decided.stored(), decided.live()), (None, 0));
    apply(database, decided, &key).unwrap();

    assert_eq!(stored(database, &list_name(&holder)), Some(layout(&[key])));
    assert_eq!(stored(database, &row_name(&key)), Some(vec![1]));
}

#[test]
fn a_malformed_list_is_refused_at_the_read_and_never_taken_for_no_list() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    plant_list(database, &holder, &[0x01, 9]);

    assert_eq!(
        read(database, &holder).err(),
        Some(StoreError::Session(SessionError::BaseKeyListMalformed))
    );
}

#[test]
fn a_key_whose_row_is_stored_already_is_refused_as_stored_and_the_list_is_not_written() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    let before = layout(&listed(3));
    plant_listed(database, &holder, &listed(3));
    let key = entry(PAIR, 9);
    plant_rows(database, &[key]);

    let decided = read(database, &holder).unwrap();
    let refused = apply(database, decided, &key);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::SeenBaseKeyStored))
    );
    assert_eq!(stored(database, &list_name(&holder)), Some(before));
}

#[test]
fn a_room_applied_after_another_append_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    plant_listed(database, &holder, &listed(3));
    let stale = read(database, &holder).unwrap();
    let first = entry(PAIR, 10);
    apply(database, read(database, &holder).unwrap(), &first).unwrap();
    let after_first = stored(database, &list_name(&holder)).unwrap();
    let late = entry(PAIR, 11);

    let refused = apply(database, stale, &late);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::BaseKeyListChanged))
    );
    assert_nothing_written(database, &holder, &after_first, &late);
}

#[test]
fn a_room_applied_after_the_owner_state_changed_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = request();
    let before = layout(&listed(3));
    plant_listed(database, &holder, &listed(3));
    let decided = read(database, &holder).unwrap();
    assert_eq!(*decided.owner(), BaseKeyOwner::Request(holder.bytes()));
    correspondents::add_for_a_test(database, &holder.account).unwrap();
    let key = entry(PAIR, 10);

    let refused = apply(database, decided, &key);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::BaseKeyOwnerChanged))
    );
    assert_nothing_written(database, &holder, &before, &key);
}

#[test]
fn a_room_for_one_account_writes_that_account_and_leaves_another_with_the_same_bytes() {
    let profile = Profile::new();
    let database = &profile.database;
    let first = accepted(database);
    let second = Holder::of(&mothers::seed_d().unwrap());
    correspondents::add_for_a_test(database, &second.account).unwrap();
    let same = layout(&listed(3));
    plant_listed(database, &first, &listed(3));
    plant_list(database, &second, &same);
    let key = entry(PAIR, 10);

    apply(database, read(database, &first).unwrap(), &key).unwrap();

    let mut written = listed(3);
    written.push(key);
    assert_eq!(stored(database, &list_name(&first)), Some(layout(&written)));
    assert_eq!(stored(database, &list_name(&second)), Some(same));
}

/// A room made from the owner and the bytes the store read but with the live count and the dead
/// pairs given, applied with `key`: what a caller that builds the facts by hand gets.
fn apply_forged(
    database: &Database,
    holder: &Holder,
    live: usize,
    dead_pairs: Vec<Pair>,
    key: &BaseKeyEntry,
) -> Result<(), StoreError> {
    let honest = read(database, holder).unwrap();
    let forged = BaseKeyListRead::new(
        *honest.owner(),
        honest.stored().map(<[u8]>::to_vec),
        live,
        dead_pairs,
    );
    apply(database, forged, key)
}

#[test]
fn a_room_from_an_understated_live_count_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = request();
    let before = layout(&listed(64));
    plant_listed(database, &holder, &listed(64));
    let key = entry(PAIR, 65);

    let refused = apply_forged(database, &holder, 0, Vec::new(), &key);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::BaseKeyListChanged))
    );
    assert_nothing_written(database, &holder, &before, &key);
}

#[test]
fn a_room_from_an_overstated_live_count_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    let before = layout(&listed(3));
    plant_listed(database, &holder, &listed(3));
    let key = entry(PAIR, 10);

    let refused = apply_forged(database, &holder, 4, Vec::new(), &key);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::BaseKeyListChanged))
    );
    assert_nothing_written(database, &holder, &before, &key);
}

#[test]
fn a_room_that_drops_a_pair_whose_rows_stand_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    let before = layout(&listed(3));
    plant_listed(database, &holder, &listed(3));
    let key = entry((8, 10), 1);

    let refused = apply_forged(database, &holder, 0, vec![PAIR], &key);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::BaseKeyListChanged))
    );
    assert_nothing_written(database, &holder, &before, &key);
}

#[test]
fn a_room_that_drops_a_pair_the_list_does_not_hold_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    let before = layout(&listed(3));
    plant_listed(database, &holder, &listed(3));
    let key = entry(PAIR, 10);

    let refused = apply_forged(database, &holder, 3, vec![(8, 10)], &key);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::BaseKeyListChanged))
    );
    assert_nothing_written(database, &holder, &before, &key);
}

#[test]
fn a_room_that_drops_a_pair_whose_rows_are_gone_is_applied_as_the_probe_would() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = accepted(database);
    let mut planted = listed(3);
    planted.extend(entries((8, 10), 1..=2));
    plant_list(database, &holder, &layout(&planted));
    plant_rows(database, &entries((8, 10), 1..=2));
    let key = entry((8, 10), 9);

    apply_forged(database, &holder, 2, vec![PAIR], &key).unwrap();

    let mut kept = entries((8, 10), 1..=2);
    kept.push(key);
    assert_eq!(stored(database, &list_name(&holder)), Some(layout(&kept)));
}
