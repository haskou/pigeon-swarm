// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of the retired signed and Kyber prekey pair (ADR 0014 section
//! 2.6.1): one transaction stores the set without the pair and deletes every
//! seen base key of the pair; the rows of the current pair stay, and nothing is
//! written before the grace period has passed.

use std::time::{Duration, UNIX_EPOCH};

use super::support::{
    RECORD_NAME, device, identity, new_database, prekeys, real_keys, registration,
};
use pigeon_core::base_key_list::{AccountBaseKeyCap, base_key_room};
use pigeon_crypto::hex;
use pigeon_crypto::prekeys::{PrivatePrekeys, RETIRED_STATIC_PREKEY_GRACE, StaticPrekeyIds};
use pigeon_crypto::session::seen_base_key::SeenBaseKey;
use pigeon_platform::clock::FixedClock;
use pigeon_store::database::Database;
use pigeon_store::error::{PrekeyError, StoreError};
use pigeon_store::private_prekeys;
use pigeon_store::seen_base_keys::{self, BaseKeyEntry};

const ROTATED_AT_MS: u64 = 1_710_000_000_000;
const CONFIRMED_AT_MS: u64 = 1_710_000_100_000;
const SEEN_PREFIX: &str = "seen-base-key.v1.";

fn at_millis(millis: u64) -> FixedClock {
    FixedClock::at(UNIX_EPOCH + Duration::from_millis(millis))
}

fn grace_end() -> u64 {
    CONFIRMED_AT_MS + u64::try_from(RETIRED_STATIC_PREKEY_GRACE.as_millis()).unwrap()
}

/// Real prekeys of device 1, registration id 7, rotated and, when `confirmed`,
/// stamped at `CONFIRMED_AT_MS`.
fn rotated(confirmed: bool) -> PrivatePrekeys {
    let mut set = prekeys(1, 7, 3);
    set.rotate_static_prekeys(&identity(), &at_millis(ROTATED_AT_MS))
        .unwrap();
    if confirmed {
        assert_eq!(set.stamp_retired(&at_millis(CONFIRMED_AT_MS)), Ok(true));
    }
    set
}

/// The name of the seen-base-key row of `entry`, in the layout of the store's `seen_base_keys`
/// module: both ids in eight hex digits, then the 33-byte key.
fn seen_name(entry: &BaseKeyEntry) -> String {
    format!(
        "{SEEN_PREFIX}{:08x}.{:08x}.{}",
        entry.signed_prekey_id(),
        entry.kyber_prekey_id(),
        hex::encode(entry.base_key())
    )
}

/// Stores two seen base keys of `pair`, listed under an account of the test as a first message
/// lists them, and returns their names.
fn store_seen(database: &Database, pair: StaticPrekeyIds) -> Vec<String> {
    let mut names = Vec::new();
    for number in [1, 2] {
        let key = SeenBaseKey::for_tests(pair.signed_prekey_id(), pair.kyber_prekey_id(), number)
            .unwrap();
        let entry = BaseKeyEntry::of(&key);
        let (account, cap) = ([7; 32], AccountBaseKeyCap::FULL);
        database
            .transaction(|transaction| {
                let read = seen_base_keys::read_list_in(transaction, &account, cap)?;
                let room = base_key_room(cap, read).expect("the list has room");
                seen_base_keys::insert_listed_in(transaction, room, &entry)
            })
            .unwrap();
        names.push(seen_name(&entry));
    }
    names
}

fn seen_rows(database: &Database) -> Vec<String> {
    let mut names = database.names_with_prefix(SEEN_PREFIX).unwrap();
    names.sort();
    names
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

fn stored(database: &Database) -> Vec<u8> {
    database.get(RECORD_NAME).unwrap().unwrap().to_vec()
}

#[test]
fn the_wipe_stores_the_set_without_the_pair_and_deletes_only_the_pairs_seen_base_keys() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let set = rotated(true);
    let retired = set.retired_prekey_ids().unwrap();
    let held = set.one_time_prekey_ids();
    private_prekeys::keep(&database, &root_key, &set).unwrap();
    let current = set.static_prekey_ids();
    store_seen(&database, retired);
    let current_rows = store_seen(&database, current);

    let wiped = private_prekeys::drop_retired(
        &database,
        &root_key,
        registration(7),
        device(1),
        &at_millis(grace_end()),
    )
    .unwrap();

    assert_eq!(wiped, Some(retired));
    assert_eq!(seen_rows(&database), sorted(current_rows));
    let loaded = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();
    assert_eq!(loaded.retired_prekey_ids(), None);
    assert_eq!(loaded.one_time_prekey_ids(), held);
}

#[test]
fn nothing_is_written_before_the_grace_ends_or_for_an_unstamped_pair() {
    for (confirmed, at) in [(true, grace_end() - 1), (false, grace_end() * 2)] {
        let (root_key, database_key, _) = real_keys();
        let directory = tempfile::tempdir().unwrap();
        let (_, database) = new_database(&directory, &database_key);
        let set = rotated(confirmed);
        private_prekeys::keep(&database, &root_key, &set).unwrap();
        let rows = store_seen(&database, set.retired_prekey_ids().unwrap());
        let record = stored(&database);

        let wiped = private_prekeys::drop_retired(
            &database,
            &root_key,
            registration(7),
            device(1),
            &at_millis(at),
        )
        .unwrap();

        assert_eq!(wiped, None, "confirmed {confirmed}");
        assert_eq!(stored(&database), record, "confirmed {confirmed}");
        assert_eq!(seen_rows(&database), sorted(rows), "confirmed {confirmed}");
    }
}

#[test]
fn a_profile_without_private_prekeys_wipes_nothing() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let wiped = private_prekeys::drop_retired(
        &database,
        &root_key,
        registration(7),
        device(1),
        &at_millis(grace_end()),
    )
    .unwrap();
    assert_eq!(wiped, None);
}

#[test]
fn a_record_of_another_device_is_refused_and_its_seen_base_keys_stay() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let set = rotated(true);
    private_prekeys::keep(&database, &root_key, &set).unwrap();
    let rows = store_seen(&database, set.retired_prekey_ids().unwrap());
    let record = stored(&database);

    let refused = private_prekeys::drop_retired(
        &database,
        &root_key,
        registration(7),
        device(2),
        &at_millis(grace_end()),
    );

    assert_eq!(
        refused,
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysDoNotOpen))
    );
    assert_eq!(stored(&database), record);
    assert_eq!(seen_rows(&database), sorted(rows));
}
