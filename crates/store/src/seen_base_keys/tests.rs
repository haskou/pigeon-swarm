// SPDX-License-Identifier: AGPL-3.0-only
//! The seen-base-key records in a real `SQLCipher` database (Argon2id at the
//! test cost). A [`SeenBaseKey`] is built only by `pigeon-crypto` from a key
//! libsignal marked, so these tests drive the record functions behind
//! [`contains`] and [`insert_in`] with the name of a 33-byte key; the SDK tests
//! store real ones from real first messages (`profile::first_message`).

use std::time::Duration;

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::create_database_key;
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::session::seen_base_key::BASE_KEY_BYTES;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::*;
use crate::error::SessionError;

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A database under a real Argon2id root key at the test cost.
fn real_database(directory: &tempfile::TempDir) -> Database {
    let password = Password::for_set("seen base keys unit test password").expect("password");
    let (memory, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stepping(Duration::from_millis(1)),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: pigeon_crypto::kdf::cost::test_cost::policy(),
    };
    let root_key = create_password_only(&password, &environment)
        .expect("root key")
        .0;
    let (database_key, _) = create_database_key(&root_key).expect("database key");
    Database::create(&directory.path().join("profile.db"), &database_key).expect("database")
}

/// The bytes of a serialized Curve25519 key: type byte `0x05`, then 32 bytes.
fn base_key(fill: u8) -> [u8; BASE_KEY_BYTES] {
    let mut key = [fill; BASE_KEY_BYTES];
    key[0] = 0x05;
    key
}

fn name(fill: u8) -> String {
    record_name_of(7, 9, &base_key(fill))
}

/// The value stored under `name`, if any.
fn stored(database: &Database, name: &str) -> Option<Vec<u8>> {
    database.get(name).unwrap().map(|value| value.to_vec())
}

/// Inserts `name` in a transaction of its own and returns what the insert said.
fn insert(database: &Database, name: &str) -> Result<bool, StoreError> {
    database.transaction(|transaction| insert_named(transaction, name))
}

#[test]
fn the_record_name_is_both_prekey_ids_then_the_base_key_in_lower_case_hex() {
    let mut key = [0xAB; BASE_KEY_BYTES];
    key[0] = 0x05;
    assert_eq!(
        record_name_of(0x0102_0A0B, 0xFFFF_FFFE, &key),
        format!("seen-base-key.v1.01020a0b.fffffffe.05{}", "ab".repeat(32)),
    );
}

#[test]
fn another_prekey_pair_or_another_key_is_another_name() {
    let key = base_key(1);
    let names = [
        record_name_of(7, 9, &key),
        record_name_of(8, 9, &key),
        record_name_of(7, 10, &key),
        record_name_of(7, 9, &base_key(2)),
    ];
    for (index, first) in names.iter().enumerate() {
        for second in &names[index + 1..] {
            assert_ne!(first, second);
        }
    }
}

#[test]
fn a_base_key_never_stored_is_not_seen() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    assert_eq!(contains_named(&database, &name(1)), Ok(false));
}

#[test]
fn a_stored_base_key_is_seen_and_only_that_one() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);

    assert_eq!(insert(&database, &name(1)), Ok(true));

    assert_eq!(contains_named(&database, &name(1)), Ok(true));
    assert_eq!(contains_named(&database, &name(2)), Ok(false));
    assert_eq!(stored(&database, &name(1)), Some(SEEN_RECORD.to_vec()));
}

#[test]
fn inserting_a_seen_base_key_twice_returns_false_and_writes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    assert_eq!(insert(&database, &name(1)), Ok(true));
    let names_before = database.names_with_prefix(NAME_PREFIX).unwrap();

    let second = database.transaction(|transaction| {
        let inserted = insert_named(transaction, &name(1))?;
        // A caller that is told "already stored" rolls back what it wrote
        // beside it; this write must not survive that.
        transaction.put_if_absent("seen-base-key-test.beside", &[1])?;
        // The answer of the real caller (`store_fresh_state` in the SDK).
        if inserted {
            Ok(())
        } else {
            Err(StoreError::Session(SessionError::SeenBaseKeyStored))
        }
    });

    assert_eq!(
        second,
        Err(StoreError::Session(SessionError::SeenBaseKeyStored))
    );
    assert_eq!(
        database.names_with_prefix(NAME_PREFIX).unwrap(),
        names_before
    );
    assert_eq!(stored(&database, &name(1)), Some(SEEN_RECORD.to_vec()));
    assert_eq!(database.get("seen-base-key-test.beside").unwrap(), None);
}

#[test]
fn an_insert_rolled_back_with_its_transaction_leaves_the_key_unseen() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);

    let rolled_back = database.transaction(|transaction| {
        assert_eq!(insert_named(transaction, &name(1)), Ok(true));
        assert_eq!(contains_named(transaction, &name(1)), Ok(true));
        Err::<(), _>(StoreError::Session(SessionError::SessionRecordChanged))
    });

    assert_eq!(
        rolled_back,
        Err(StoreError::Session(SessionError::SessionRecordChanged))
    );
    assert_eq!(contains_named(&database, &name(1)), Ok(false));
}

#[test]
fn a_malformed_seen_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    let damaged: [&[u8]; 4] = [&[], &[2], &[FORMAT_SEEN, 0], &[0]];
    for (index, value) in damaged.into_iter().enumerate() {
        let fill = u8::try_from(index).unwrap() + 1;
        database.put(&name(fill), value).unwrap();

        assert_eq!(
            contains_named(&database, &name(fill)),
            Err(StoreError::Session(SessionError::SeenBaseKeyMalformed)),
            "a damaged record is never read as not seen"
        );
        assert_eq!(
            insert(&database, &name(fill)),
            Err(StoreError::Session(SessionError::SeenBaseKeyMalformed))
        );
        assert_eq!(
            stored(&database, &name(fill)),
            Some(value.to_vec()),
            "a damaged record is never written over"
        );
    }
}
