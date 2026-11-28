// SPDX-License-Identifier: AGPL-3.0-only
//! Writing the private prekeys once, loading them back and refusing a record that does not open for the device ids.

use super::support::{
    RECORD_NAME, device, new_database, prekeys, real_keys, registration, reopen, sorted,
};
use pigeon_crypto::error::{CryptoError, LocalProtectionError};
use pigeon_crypto::prekey_batch::generate_one_time_prekeys;
use pigeon_crypto::prekeys::MAX_HELD_ONE_TIME_PREKEYS;
use pigeon_store::error::{PrekeyError, StoreError};
use pigeon_store::private_prekeys;

#[test]
fn a_profile_without_private_prekeys_loads_none() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);

    let loaded = private_prekeys::load(&database, &root_key, registration(7), device(1)).unwrap();

    assert!(loaded.is_none());
}

#[test]
fn kept_private_prekeys_load_back_after_a_restart() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let kept = prekeys(1, 7, 12);
    private_prekeys::keep(&database, &root_key, &kept).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let loaded = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();

    assert_eq!(
        sorted(loaded.one_time_prekey_ids()),
        sorted(kept.one_time_prekey_ids())
    );
    assert_eq!(loaded.one_time_prekey_ids().len(), 12);
}

#[test]
fn the_stored_record_is_a_sealed_version_one_record_longer_than_its_overhead() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let kept = prekeys(1, 7, 3);

    private_prekeys::keep(&database, &root_key, &kept).unwrap();

    let record = database.get(RECORD_NAME).unwrap().unwrap();
    assert_eq!(record[0], 1, "format version first");
    // Version, nonce, tag, signed prekey, Kyber prekey, count and 3 one-time
    // prekeys: the record is longer than its overhead and carries a ciphertext.
    assert!(record.len() > 1 + 12 + 16 + 3 * 69);
}

#[test]
fn a_second_set_is_refused_and_the_first_record_is_untouched() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 4)).unwrap();
    let stored = database.get(RECORD_NAME).unwrap().unwrap().to_vec();

    let refused = private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 5));

    assert_eq!(
        refused.unwrap_err(),
        StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld)
    );
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

/// No set above the cap can reach `keep`: the merge refuses the key over it,
/// and the set it leaves is kept whole at the cap.
#[test]
fn a_set_at_the_cap_refuses_one_more_key_and_is_kept_with_the_ones_it_held() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let mut at_the_cap = prekeys(1, 7, MAX_HELD_ONE_TIME_PREKEYS);
    let held = at_the_cap.one_time_prekey_ids();
    let (_, more) = generate_one_time_prekeys(1, &|id| held.contains(&id)).unwrap();

    let refused = at_the_cap.add_one_time_prekeys(more);
    private_prekeys::keep(&database, &root_key, &at_the_cap).unwrap();

    assert_eq!(refused, Err(CryptoError::TooManyOneTimePrekeys));
    let loaded = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();
    assert_eq!(loaded.one_time_prekey_ids(), held);
}

#[test]
fn a_record_sealed_for_another_registration_id_is_a_store_error_not_a_wrong_password() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 2)).unwrap();

    let error = private_prekeys::load(&database, &root_key, registration(8), device(1))
        .err()
        .unwrap();

    assert_eq!(
        error,
        StoreError::Prekey(PrekeyError::PrivatePrekeysDoNotOpen)
    );
}

#[test]
fn a_record_sealed_for_another_device_id_is_a_store_error_not_a_wrong_password() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 2)).unwrap();

    let error = private_prekeys::load(&database, &root_key, registration(7), device(2))
        .err()
        .unwrap();

    assert_eq!(
        error,
        StoreError::Prekey(PrekeyError::PrivatePrekeysDoNotOpen)
    );
}

#[test]
fn a_record_of_an_unknown_format_version_keeps_the_version_error() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 2)).unwrap();
    let mut record = database.get(RECORD_NAME).unwrap().unwrap().to_vec();
    record[0] = 2;
    database.put(RECORD_NAME, &record).unwrap();

    let error = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .err()
        .unwrap();

    assert_eq!(
        error,
        StoreError::Protection(LocalProtectionError::FormatVersionUnknown)
    );
}

#[test]
fn an_edited_record_is_a_store_error_and_is_not_rewritten() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 2)).unwrap();
    let mut record = database.get(RECORD_NAME).unwrap().unwrap().to_vec();
    let last = record.len() - 1;
    record[last] ^= 1;
    database.put(RECORD_NAME, &record).unwrap();

    let error = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .err()
        .unwrap();

    assert_eq!(
        error,
        StoreError::Prekey(PrekeyError::PrivatePrekeysDoNotOpen)
    );
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), record);
}

// --- Replacing the held set ---

#[test]
fn a_set_kept_in_a_transaction_is_stored_with_it_and_loads_back() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let kept = prekeys(1, 7, 6);

    database
        .transaction(|transaction| {
            private_prekeys::keep_in(transaction, &root_key, &kept)?;
            Ok::<_, StoreError>(())
        })
        .unwrap();

    let loaded = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();
    assert_eq!(
        sorted(loaded.one_time_prekey_ids()),
        sorted(kept.one_time_prekey_ids())
    );
}

#[test]
fn a_second_set_kept_in_a_transaction_is_refused_and_rolls_back_the_write_beside_it() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 4)).unwrap();
    let stored = database.get(RECORD_NAME).unwrap().unwrap().to_vec();

    let refused = database.transaction(|transaction| {
        assert!(
            transaction
                .put_if_absent("beside.v1", b"written beside")
                .unwrap()
        );
        private_prekeys::keep_in(transaction, &root_key, &prekeys(1, 7, 5))?;
        Ok::<_, StoreError>(())
    });

    assert_eq!(
        refused.unwrap_err(),
        StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld)
    );
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
    assert!(database.get("beside.v1").unwrap().is_none());
}
