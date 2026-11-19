// SPDX-License-Identifier: AGPL-3.0-only
//! The creation and loading of the device state: registration id, sealed key and refusals of malformed records.

use super::support::{RECORD_NAME, device, new_database, real_keys, reopen, stored_record};
use crate::shared::FixedClock;
use pigeon_crypto::device_bundle::sign_device_bundle;
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use pigeon_crypto::prekeys::generate_static_prekeys_with_registration_id;
use pigeon_crypto::seed::Seed;
use pigeon_store::device_state::DeviceState;
use pigeon_store::error::{IdentityError, StoreError};

#[test]
fn a_new_device_gets_a_state_and_the_same_one_after_a_restart() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);

    let created = DeviceState::load_or_create(&database, &root_key).unwrap();
    let created_public = created.auth_key().public_key().unwrap();
    let created_id = created.registration_id();
    drop(created);
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let loaded = DeviceState::load_or_create(&database, &root_key).unwrap();
    assert_eq!(loaded.registration_id(), created_id);
    assert_eq!(loaded.auth_key().public_key().unwrap(), created_public);
    // The loaded key is the same key: its signature verifies under the
    // public key made before the restart.
    let signature = loaded.auth_key().sign(b"challenge").unwrap();
    assert_eq!(created_public.verify(b"challenge", &signature), Ok(()));
}

#[test]
fn loading_from_an_empty_database_finds_no_state_and_writes_none() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    assert!(DeviceState::load(&database, &root_key).unwrap().is_none());
    assert!(database.get(RECORD_NAME).unwrap().is_none());
}

#[test]
fn the_registration_id_is_in_every_bundle_and_session_of_the_device() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let seed = Seed::from_provisioning(
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
    )
    .unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let own = RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .clone();

    let published = |state: &DeviceState| {
        let (bundle, _) = generate_static_prekeys_with_registration_id(
            &identity,
            device(2),
            state.registration_id(),
            &FixedClock,
        )
        .unwrap();
        sign_device_bundle(state.auth_key(), &own, 1, &bundle)
            .unwrap()
            .registration_id
    };

    let state = DeviceState::load_or_create(&database, &root_key).unwrap();
    let first_bundle = published(&state);
    // A second bundle (a rotation of the signed prekey) in the same run.
    let second_bundle = published(&state);
    let expected = state.registration_id().get();
    drop(state);
    drop(database);

    // And a third one after a restart.
    let reloaded =
        DeviceState::load_or_create(&reopen(&path, &root_key, &wrapped), &root_key).unwrap();
    let third_bundle = published(&reloaded);
    assert_eq!([first_bundle, second_bundle, third_bundle], [expected; 3]);

    // The session the device starts announces the same value: the unit tests
    // of `pigeon-crypto` read it back from the bytes libsignal built
    // (`session::registration_id_tests`).
}

#[test]
fn another_root_key_does_not_open_the_stored_device_key() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    DeviceState::load_or_create(&database, &root_key).unwrap();

    let (other_root_key, _, _) = real_keys();
    let result = DeviceState::load_or_create(&database, &other_root_key);
    assert_eq!(
        result.err(),
        Some(StoreError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    );
}

#[test]
fn the_stored_record_is_sealed_and_an_edit_of_any_byte_is_refused() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let state = DeviceState::load_or_create(&database, &root_key).unwrap();
    let original = stored_record(&database);
    assert_eq!(original.len(), WrappedDeviceAuthKey::LEN + 4);
    assert_eq!(original[0], 1, "format version");
    assert_eq!(
        original[WrappedDeviceAuthKey::LEN..],
        state.registration_id().get().to_be_bytes()
    );

    for index in 0..original.len() {
        let mut edited = original.clone();
        edited[index] ^= 0x01;
        database.put(RECORD_NAME, &edited).unwrap();
        assert!(
            DeviceState::load_or_create(&database, &root_key).is_err(),
            "an edit at byte {index} must not load"
        );
        assert_eq!(
            stored_record(&database),
            edited,
            "a record that does not load is left as it is, not replaced"
        );
    }
}

#[test]
fn records_of_the_wrong_shape_are_refused_and_never_replaced() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    DeviceState::load_or_create(&database, &root_key).unwrap();
    let valid = stored_record(&database);

    let short_key = valid[..WrappedDeviceAuthKey::LEN - 1].to_vec();
    let short_id = valid[..valid.len() - 1].to_vec();
    let extended = [valid.as_slice(), &[0]].concat();
    let mut zero_id = valid.clone();
    zero_id[WrappedDeviceAuthKey::LEN..].copy_from_slice(&0_u32.to_be_bytes());
    let mut huge_id = valid.clone();
    huge_id[WrappedDeviceAuthKey::LEN..].copy_from_slice(&u32::MAX.to_be_bytes());
    for (record, expected) in [
        (
            short_key,
            StoreError::Protection(LocalProtectionError::Malformed),
        ),
        (
            short_id,
            StoreError::Identity(IdentityError::DeviceStateMalformed),
        ),
        (
            extended,
            StoreError::Identity(IdentityError::DeviceStateMalformed),
        ),
        (
            zero_id,
            StoreError::Identity(IdentityError::DeviceStateMalformed),
        ),
        (
            huge_id,
            StoreError::Identity(IdentityError::DeviceStateMalformed),
        ),
        (
            vec![],
            StoreError::Protection(LocalProtectionError::Malformed),
        ),
        (
            vec![0, 1, 2],
            StoreError::Protection(LocalProtectionError::FormatVersionBelowFloor),
        ),
        (
            vec![2; 100],
            StoreError::Protection(LocalProtectionError::FormatVersionUnknown),
        ),
    ] {
        database.put(RECORD_NAME, &record).unwrap();
        assert_eq!(
            DeviceState::load_or_create(&database, &root_key).err(),
            Some(expected),
            "record of {} bytes",
            record.len()
        );
        assert_eq!(stored_record(&database), record, "not replaced");
    }
}

#[test]
fn two_devices_get_different_ids_keys_and_records() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, first_database) = new_database(&directory, &database_key);
    let second_directory = tempfile::tempdir().unwrap();
    let (_, second_database) = new_database(&second_directory, &database_key);

    let first = DeviceState::load_or_create(&first_database, &root_key).unwrap();
    let second = DeviceState::load_or_create(&second_database, &root_key).unwrap();
    assert_ne!(
        first.auth_key().public_key().unwrap(),
        second.auth_key().public_key().unwrap()
    );
    assert_ne!(
        stored_record(&first_database),
        stored_record(&second_database)
    );
}
