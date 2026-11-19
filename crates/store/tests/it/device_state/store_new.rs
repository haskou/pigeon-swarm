// SPDX-License-Identifier: AGPL-3.0-only
//! `store_new` stores the offered key, once, and refuses another key or registration id.

use super::support::{new_database, real_keys, reopen, stored_record};
use pigeon_crypto::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use pigeon_store::device_state::DeviceState;
use pigeon_store::error::{IdentityError, StoreError};

/// A permanent device key the way a new device makes it before its profile
/// exists: from the operating system generator, no profile to hedge with.
fn offered_key() -> pigeon_crypto::device_auth::DeviceAuthKey {
    pigeon_crypto::device_auth::DeviceAuthKey::generate_for_tests().unwrap()
}

fn registration_id(value: u32) -> pigeon_crypto::registration_id::RegistrationId {
    pigeon_crypto::registration_id::RegistrationId::new(value).unwrap()
}

/// The error of a store call whose success type has no `Debug` (a secret).
fn refusal(result: Result<DeviceState, StoreError>) -> StoreError {
    result.err().expect("expected a refusal")
}

#[test]
fn store_new_stores_the_offered_key_and_it_loads_back_after_a_restart() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let key = offered_key();
    let offered_public = key.public_key().unwrap();

    let stored = DeviceState::store_new(&database, &root_key, &key, registration_id(4242)).unwrap();
    assert_eq!(stored.registration_id(), registration_id(4242));
    assert_eq!(stored.auth_key().public_key().unwrap(), offered_public);
    drop(stored);
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let loaded = DeviceState::load_or_create(&database, &root_key).unwrap();
    assert_eq!(loaded.registration_id(), registration_id(4242));
    assert_eq!(loaded.auth_key().public_key().unwrap(), offered_public);
    // The loaded key is the offered key itself: its signature verifies under
    // the public key the linking reply carried.
    let signature = loaded.auth_key().sign(b"challenge").unwrap();
    assert_eq!(offered_public.verify(b"challenge", &signature), Ok(()));
}

#[test]
fn store_new_writes_the_record_layout_of_the_creation_path() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let key = offered_key();

    DeviceState::store_new(&database, &root_key, &key, registration_id(0x3FFC)).unwrap();

    // wrapped device authentication key (61) | registration_id (4, big endian)
    let record = stored_record(&database);
    assert_eq!(record.len(), WrappedDeviceAuthKey::LEN + 4);
    assert_eq!(
        record[WrappedDeviceAuthKey::LEN..],
        0x3FFC_u32.to_be_bytes()
    );
    let wrapped = WrappedDeviceAuthKey::from_bytes(&record[..WrappedDeviceAuthKey::LEN]).unwrap();
    let opened = pigeon_crypto::device_auth::DeviceAuthKey::open_sealed(
        &root_key,
        &wrapped,
        registration_id(0x3FFC),
    )
    .unwrap();
    assert_eq!(opened.public_key().unwrap(), key.public_key().unwrap());
}

#[test]
fn store_new_again_with_the_same_key_returns_the_stored_state_and_rewrites_nothing() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let key = offered_key();
    DeviceState::store_new(&database, &root_key, &key, registration_id(7)).unwrap();
    let record = stored_record(&database);

    let again = DeviceState::store_new(&database, &root_key, &key, registration_id(7)).unwrap();

    assert_eq!(again.registration_id(), registration_id(7));
    assert_eq!(
        again.auth_key().public_key().unwrap(),
        key.public_key().unwrap()
    );
    // A rewrite would draw a new hedged nonce, so equal bytes mean no write.
    assert_eq!(stored_record(&database), record, "record not rewritten");
}

#[test]
fn store_new_with_another_key_is_refused_and_the_stored_state_stays() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let first = offered_key();
    DeviceState::store_new(&database, &root_key, &first, registration_id(7)).unwrap();
    let record = stored_record(&database);

    let refused = refusal(DeviceState::store_new(
        &database,
        &root_key,
        &offered_key(),
        registration_id(7),
    ));

    assert_eq!(
        refused,
        StoreError::Identity(IdentityError::DeviceStateMismatch)
    );
    assert_eq!(stored_record(&database), record, "record not rewritten");
    let stored = DeviceState::load(&database, &root_key).unwrap().unwrap();
    assert_eq!(
        stored.auth_key().public_key().unwrap(),
        first.public_key().unwrap()
    );
}

#[test]
fn store_new_with_another_registration_id_is_refused_and_the_stored_state_stays() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let key = offered_key();
    DeviceState::store_new(&database, &root_key, &key, registration_id(7)).unwrap();
    let record = stored_record(&database);

    let refused = refusal(DeviceState::store_new(
        &database,
        &root_key,
        &key,
        registration_id(8),
    ));

    assert_eq!(
        refused,
        StoreError::Identity(IdentityError::DeviceStateMismatch)
    );
    assert_eq!(stored_record(&database), record, "record not rewritten");
}

#[test]
fn store_new_over_a_state_made_by_load_or_create_is_refused_and_keeps_it() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let created = DeviceState::load_or_create(&database, &root_key).unwrap();
    let record = stored_record(&database);

    let refused = refusal(DeviceState::store_new(
        &database,
        &root_key,
        &offered_key(),
        created.registration_id(),
    ));

    assert_eq!(
        refused,
        StoreError::Identity(IdentityError::DeviceStateMismatch)
    );
    assert_eq!(stored_record(&database), record, "record not rewritten");
}
