// SPDX-License-Identifier: AGPL-3.0-only
//! The own account at its maximum in the fill of the cost of the whole open (ADR 0028 section
//! 2.10), and what the reads of it cost beside `Database::open`: the observed set of 1 024 keys
//! with its anchor, the notices, and the sweep of the rows of revoked own keys, which reads the
//! observation only when the account holds a session or a grant.

use std::collections::BTreeSet;

use pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN;
use pigeon_crypto::session::record::StoredAddressKey;
use pigeon_store::{received_grants, sessions};

use super::*;

/// Stores the own account at its maximum: the observed set and anchor of `MAX_OBSERVED_KEYS` keys,
/// `MAX_NOTICES` pending notices, each in a change of its own, and a session of one device that no
/// list revokes, so the sweep reads the whole set and deletes nothing. Returns the account.
pub(super) fn fill_own_account(database: &Database) -> AccountId {
    let account = OwnAccount::new();
    let (keys, _) = store_full_observed_set(database, &account);
    store_notices(database, &changes_of_shape('a'));
    assert_eq!(
        own_device_notices::notices(database).unwrap().len(),
        MAX_NOTICES
    );
    let live = keys.last().unwrap();
    let sibling = remote_device(&seed_bytes(OWN_SEED_PREFIX, 0), MAX_DEVICE_ID, *live);
    let address = SessionRecordAddress::of(&sibling).unwrap();
    database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&address, &[0x5A; 1])
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();
    let own = account.account_id();
    assert_eq!(held_own_keys(database, &own).len(), 1);
    own
}

/// The key hashes of the own rows: where the sweep of the own account starts.
fn held_own_keys(database: &Database, own: &AccountId) -> BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]> {
    let mut held =
        sessions::session_key_hashes_of(database, &StoredAddressKey::account_part_of(own)).unwrap();
    held.extend(received_grants::sender_key_hashes_of(database, own).unwrap());
    held
}

/// Prints the reads of the own account and returns the time of those that the profile open makes:
/// the sweep of the own rows.
pub(super) fn print_own_reads(label: &str, database: &Database, own: &AccountId) -> Duration {
    let sweep = median_of(|_| {
        timed(|| {
            let held = held_own_keys(database, own);
            assert_eq!(held.len(), 1);
            let observation = own_device_notices::load_raw_observation(database, own)
                .unwrap()
                .unwrap();
            assert_eq!(observation.revoked_in(&held).len(), 0);
        })
        .1
    });
    let permit =
        median_of(|_| timed(|| own_device_notices::load_raw_observation(database, own).unwrap()).1);
    let checked =
        median_of(|_| timed(|| own_device_notices::load_observation(database, own).unwrap()).1);
    println!(
        "{label}: own account: sweep of the own rows at the open {sweep:?}; calls: read of a send \
         permit {permit:?}, the observation with every key checked {checked:?}"
    );
    sweep
}

#[test]
fn the_own_account_of_the_fill_makes_the_sweep_read_the_whole_observation() {
    let profile = Profile::new();
    let own = fill_own_account(&profile.database);
    let (observed, _) = own_device_notices::load_observation(&profile.database, &own).unwrap();
    assert_eq!(observed.len(), MAX_OBSERVED_KEYS);
    print_own_reads("fill", &profile.database, &own);
}
