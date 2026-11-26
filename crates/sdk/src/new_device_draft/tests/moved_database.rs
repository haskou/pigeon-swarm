// SPDX-License-Identifier: AGPL-3.0-only
//! The activation of a new device beside a key file whose database the user
//! moved away: "no database" alone never proves a leftover, so the activation
//! refuses the path and removes nothing, the key file, its locators, the
//! attempt list and the T1 item included, and runs no clean-up of the list.
//!
//! Real Argon2id, real wraps and real `SQLCipher` databases; the T1 store is the
//! counting store of `profile::test_environment`, installed on the thread while
//! the profile and the draft are made and while the activation runs.

use crate::profile::environment::DraftEnvironment;
use std::path::{Path, PathBuf};

use pigeon_platform::keystore::Availability;
use pigeon_store::key_files::PlatformFiles;

use super::{
    Drafted,
    activation::{DEVICE, database_path, device, listed, real_stat},
    drafted, seed,
};
use crate::{
    new_device_draft::{ActivationError, activate::Ports},
    profile::{
        FirstRunChoice, Profile,
        test_environment::{CountingKeyStore, Script, with_key_store},
    },
    test_files,
};

/// The password of the profile whose database moved away.
const PASSWORD: &[u8] = b"the password of the moved profile";

/// The name and bytes of every file in `directory` but the lock sidecar
/// `<db>.lock`, sorted.
fn files_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name().to_string_lossy().rsplit('.').next() != Some("lock"))
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect();
    files.sort();
    files
}

/// Creates a profile at `database` under `store`, closes it, and moves its
/// database into `elsewhere`. Returns where the database went.
fn plant_a_profile_whose_database_moved_away(
    store: &CountingKeyStore,
    database: &Path,
    elsewhere: &Path,
) -> PathBuf {
    let made = with_key_store(store, || {
        Profile::open_or_create(database, PASSWORD, super::SEED_TEXT)
    });
    drop(made.unwrap());
    let moved = elsewhere.join("profile.db");
    test_files::rename(database, &moved).unwrap();
    moved
}

/// Activates `drafted` at `database` as the linking listed it, under `store`.
fn activate_on(
    store: &CountingKeyStore,
    drafted: &Drafted,
    database: &Path,
) -> Result<Profile, ActivationError> {
    let seed = seed();
    let facts = listed(drafted, &seed, device(DEVICE));
    let ports = Ports {
        files: &PlatformFiles,
        stat: &real_stat,
    };
    with_key_store(store, || {
        drafted.drafter.activate_in_with_choice(
            &facts,
            database,
            &ports,
            FirstRunChoice::FollowSelection,
        )
    })
}

/// On both tiers the activation answers `AlreadyExists`
/// beside a key file whose database moved away; every file stays byte for
/// byte, the store is asked nothing (no clean-up, no T1 item removed), and the
/// moved database opens again once it is back.
#[test]
fn an_activation_beside_a_key_file_whose_database_moved_away_keeps_every_file() {
    for script in [Script::present(), Script::answering(Availability::Absent)] {
        let tier = format!("{:?}", script.available);
        let (directory, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let database = database_path(&directory);
        let store = CountingKeyStore::new(script);
        let moved = plant_a_profile_whose_database_moved_away(&store, &database, elsewhere.path());
        let drafted = with_key_store(&store, drafted);
        let (before, items, calls) = (
            files_of(directory.path()),
            store.item_names(),
            store.calls(),
        );

        let activated = activate_on(&store, &drafted, &database);

        assert!(
            matches!(activated, Err(ActivationError::AlreadyExists)),
            "{tier}: {:?}",
            activated.err()
        );
        assert_eq!(files_of(directory.path()), before, "{tier}");
        assert_eq!(store.item_names(), items, "{tier}");
        assert_eq!(store.calls(), calls, "{tier}: the store was asked nothing");
        test_files::rename(&moved, &database).unwrap();
        let reopened = with_key_store(&store, || {
            Profile::open_existing_in(&database, PASSWORD, &DraftEnvironment::for_open())
        });
        assert!(reopened.is_ok(), "{tier}: {:?}", reopened.err());
    }
}
