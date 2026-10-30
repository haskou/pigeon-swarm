// SPDX-License-Identifier: AGPL-3.0-only
//! The seed a profile keeps (PS-826): a real `SQLCipher` profile, the
//! production Argon2id, real seeds and real accounts. The sealed record is
//! edited, swapped and removed through the profile's own database handle.

use std::sync::{Arc, Mutex};

use tracing::{Event, Metadata, span};

use super::*;
use crate::kdf_slots::exclusive_memory_lock;

const SEALED_SEED_RECORD: &str = "seed.sealed.v1";

fn create(path: &Path, seed: &[u8]) -> Profile {
    let _lock = exclusive_memory_lock();
    Profile::open_or_create(path, PASSWORD.as_bytes(), seed).unwrap()
}

fn open_password_only(path: &Path, password: &[u8]) -> Result<Profile, ProfileError> {
    let _lock = exclusive_memory_lock();
    Profile::open(path, password)
}

fn open_with_seed(path: &Path, seed: &[u8]) -> Result<Profile, ProfileError> {
    let _lock = exclusive_memory_lock();
    Profile::open_or_create(path, PASSWORD.as_bytes(), seed)
}

fn sealed_record(profile: &Profile) -> Option<Vec<u8>> {
    profile
        .database
        .get(SEALED_SEED_RECORD)
        .unwrap()
        .map(|record| record.to_vec())
}

fn identity_of(seed: &Seed) -> Vec<u8> {
    seed.identity()
        .unwrap()
        .public_key()
        .unwrap()
        .serialize()
        .to_vec()
}

fn identity_of_bytes(seed: &[u8]) -> Vec<u8> {
    identity_of(&Seed::from_provisioning(seed).unwrap())
}

/// Every run of 8 seed characters: a seed copied in part is still found.
fn holds_a_seed_run(haystack: &[u8], seed: &[u8]) -> bool {
    seed.windows(8)
        .any(|run| haystack.windows(run.len()).any(|window| window == run))
}

#[test]
fn a_profile_reopens_after_a_restart_with_the_password_only() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let made = create(&path, SEED);
    let device_key = public_key_of(&made);
    drop(made);

    let reopened = open_password_only(&path, PASSWORD.as_bytes()).unwrap();

    assert_eq!(public_key_of(&reopened), device_key);
    assert_eq!(
        identity_of(&reopened.stored_seed().unwrap()),
        identity_of_bytes(SEED)
    );
    let account = reopened.stored_account().unwrap();
    assert_eq!(account.device_id(), reopened.device_id());
}

#[test]
fn a_wrong_password_opens_nothing_and_changes_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(create(&path, SEED));
    let key_file = std::fs::read(directory.path().join("profile.db.rootkey")).unwrap();
    let database = std::fs::read(&path).unwrap();

    let error = open_password_only(&path, b"not the password")
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Protection(LocalProtectionError::WrongPasswordOrFactor)
    ));
    assert_eq!(
        std::fs::read(directory.path().join("profile.db.rootkey")).unwrap(),
        key_file
    );
    assert_eq!(std::fs::read(&path).unwrap(), database);
}

#[test]
fn a_new_profile_holds_its_sealed_seed_from_its_first_moment() {
    let directory = tempfile::tempdir().unwrap();
    let profile = create(&database_path(&directory), SEED);

    let record = sealed_record(&profile).unwrap();

    // Mutation control M2: the raw record (read past the page encryption) is
    // the 93-byte sealed form, not the seed.
    assert_eq!(record.len(), 93);
    assert!(!holds_a_seed_run(&record, SEED));
}

#[test]
fn a_tampered_sealed_seed_is_refused_by_every_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = create(&path, SEED);
    let mut record = sealed_record(&profile).unwrap();
    record[40] ^= 0x01;
    profile.database.put(SEALED_SEED_RECORD, &record).unwrap();
    drop(profile);

    let password_only = open_password_only(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();
    let with_seed = open_with_seed(&path, SEED).err().unwrap();

    for error in [password_only, with_seed] {
        assert!(
            matches!(
                error,
                ProfileError::Protection(LocalProtectionError::WrongPasswordOrFactor)
            ),
            "{error:?}"
        );
    }
}

#[test]
fn a_sealed_seed_swapped_in_from_another_profile_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let other_path = directory.path().join("other.db");
    // The same account on both profiles: only the root key tells them apart.
    let other = create(&other_path, SEED);
    let foreign = sealed_record(&other).unwrap();
    drop(other);
    let profile = create(&path, SEED);
    profile.database.put(SEALED_SEED_RECORD, &foreign).unwrap();
    drop(profile);

    let error = open_password_only(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Protection(LocalProtectionError::WrongPasswordOrFactor)
    ));
}

#[test]
fn a_profile_without_a_sealed_seed_is_refused_by_the_password_open_and_migrated_by_a_seed_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = create(&path, SEED);
    // A profile made before PS-826: the binding, no sealed seed.
    profile.database.delete(SEALED_SEED_RECORD).unwrap();
    drop(profile);

    let refused = open_password_only(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();
    assert!(matches!(refused, ProfileError::SeedNotStored));

    let migrated = open_with_seed(&path, SEED).unwrap();
    assert_eq!(
        sealed_record(&migrated).map(|record| record.len()),
        Some(93)
    );
    drop(migrated);
    let reopened = open_password_only(&path, PASSWORD.as_bytes()).unwrap();
    assert_eq!(
        identity_of(&reopened.stored_seed().unwrap()),
        identity_of_bytes(SEED)
    );
}

#[test]
fn the_password_open_of_a_profile_without_a_sealed_seed_writes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = create(&path, SEED);
    profile.database.delete(SEALED_SEED_RECORD).unwrap();
    drop(profile);
    let database = std::fs::read(&path).unwrap();

    let _refused = open_password_only(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();

    assert_eq!(std::fs::read(&path).unwrap(), database);
}

#[test]
fn a_seed_of_another_account_neither_opens_nor_replaces_the_sealed_seed() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = create(&path, SEED);
    let record = sealed_record(&profile).unwrap();
    drop(profile);

    let error = open_with_seed(&path, OTHER_SEED).err().unwrap();

    assert!(matches!(error, ProfileError::AccountMismatch));
    let reopened = open_password_only(&path, PASSWORD.as_bytes()).unwrap();
    assert_eq!(sealed_record(&reopened).unwrap(), record);
}

#[test]
fn the_account_of_a_caller_seed_must_be_the_bound_one() {
    let directory = tempfile::tempdir().unwrap();
    let profile = create(&database_path(&directory), SEED);

    let error = profile.account(OTHER_SEED).err().unwrap();

    assert!(matches!(
        error,
        crate::error::SdkError::Store(StoreError::AccountMismatch)
    ));
    assert!(profile.account(SEED).is_ok());
}

#[test]
fn a_recovery_profile_holds_its_sealed_seed_and_opens_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let seed = Seed::from_provisioning(SEED).unwrap();
    let profile = {
        let _lock = exclusive_memory_lock();
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            DeviceId::new(2).unwrap(),
        )
        .unwrap()
    };

    assert_eq!(sealed_record(&profile).map(|record| record.len()), Some(93));
    assert_eq!(
        identity_of(&profile.stored_seed().unwrap()),
        identity_of_bytes(SEED)
    );
    drop(profile);
    let reopened = open_password_only(&path, PASSWORD.as_bytes()).unwrap();
    assert_eq!(reopened.device_id().get(), 2);
}

/// Collects the text of every event and span field of the thread it is
/// installed on, at every level.
#[derive(Clone, Default)]
struct AllEvents(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for AllEvents {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
        let mut text = String::new();
        attributes.record(&mut FieldText(&mut text));
        self.0.lock().unwrap().push(text);
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, record: &span::Record<'_>) {
        let mut text = String::new();
        record.record(&mut FieldText(&mut text));
        self.0.lock().unwrap().push(text);
    }
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut text = format!("{} ", event.metadata().name());
        event.record(&mut FieldText(&mut text));
        self.0.lock().unwrap().push(text);
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

/// The canary of PS-826: through creation, a password-only open, a wrong
/// password, a tampered record and a migration, no run of the seed's bytes is
/// in any log line, error text or file of the profile directory (the database
/// is read raw, as `SQLCipher` pages: the seed is only inside them, sealed).
#[test]
fn the_seed_appears_in_no_log_error_or_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let events = AllEvents::default();
    let errors = tracing::subscriber::with_default(events.clone(), || {
        let profile = create(&path, SEED);
        let mut record = sealed_record(&profile).unwrap();
        drop(profile);
        let wrong = open_password_only(&path, b"not the password")
            .err()
            .unwrap();
        let reopened = open_password_only(&path, PASSWORD.as_bytes()).unwrap();
        record[50] ^= 0x01;
        reopened.database.put(SEALED_SEED_RECORD, &record).unwrap();
        drop(reopened);
        let tampered = open_password_only(&path, PASSWORD.as_bytes())
            .err()
            .unwrap();
        let mismatch = open_with_seed(&path, OTHER_SEED).err().unwrap();
        [wrong, tampered, mismatch]
    });

    for error in &errors {
        let shown = format!("{error} {error:?}");
        assert!(!holds_a_seed_run(shown.as_bytes(), SEED), "{shown}");
        assert!(!holds_a_seed_run(shown.as_bytes(), OTHER_SEED), "{shown}");
    }
    for line in events.0.lock().unwrap().iter() {
        assert!(!holds_a_seed_run(line.as_bytes(), SEED), "{line}");
    }
    for entry in std::fs::read_dir(directory.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!holds_a_seed_run(&bytes, SEED));
    }
}
