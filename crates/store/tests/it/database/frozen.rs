// SPDX-License-Identifier: AGPL-3.0-only
//! A database file committed to the repository opens with this build and reads
//! its records: the cipher settings that the store pins after the key (page
//! size, HMAC, KDF and the rest of the policy) are the ones a file of an
//! earlier build was written with. A library or a policy whose settings moved
//! fails here before it fails on a user's profile.
//!
//! The fixture is `frozen/`: the database file, its wrapped root key (Argon2id
//! at the test cost, password [`PASSWORD`]) and its wrapped database key, made
//! once by [`regenerate_the_frozen_database`] from the seed of test account A
//! (`pigeon_crypto::mothers`). Regenerate it only when the cipher policy
//! changes on purpose, and say why in the change: a new file proves nothing
//! about the old ones (there are no users, so no older format is read, but this
//! build must read the file it wrote).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::shared::{FixedClock, with_environment};
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::database_key::{
    WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    WrappedRootKey, create_password_only_with_seed, unlock_password_only_for_tests,
};
use pigeon_crypto::mothers;
use pigeon_crypto::password::Password;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::create_new_private;
use pigeon_store::database::Database;

/// The password of the frozen profile.
const PASSWORD: &str = "frozen store test password";
/// The files of the fixture, in `frozen/`.
const DATABASE_FILE: &str = "profile.db";
const ROOT_KEY_FILE: &str = "root-key.wrap";
const DATABASE_KEY_FILE: &str = "database-key.wrap";

/// The records of the frozen profile: a short value, one that fills an
/// overflow page and one that needs a chain of two.
fn records() -> [(&'static str, Vec<u8>); 3] {
    [
        ("frozen.short", b"a short value".to_vec()),
        ("frozen.overflow", vec![0x5a; 1000]),
        ("frozen.chain", vec![0xa5; 5000]),
    ]
}

fn frozen_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it/database/frozen")
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(frozen_dir().join(name)).unwrap()
}

#[test]
fn a_committed_database_file_opens_and_reads_its_records() {
    let wrapped_root =
        WrappedRootKey::from_bytes_with_cost(&read(ROOT_KEY_FILE), test_cost::policy()).unwrap();
    let password = Password::for_unlock(PASSWORD).unwrap();
    let (root_key, _) = with_environment(|environment| {
        unlock_password_only_for_tests(&wrapped_root, &password, RamPolicy::Checked, environment)
            .unwrap()
    })
    .into_parts(&KeyProtectionCharter::mint());
    let wrapped_database = WrappedDatabaseKey::from_bytes(&read(DATABASE_KEY_FILE)).unwrap();
    let database_key = open_database_key(&root_key, &wrapped_database).unwrap();

    let directory = tempfile::tempdir().unwrap();
    let copy = directory.path().join(DATABASE_FILE);
    create_new_private(&copy)
        .and_then(|file| file.into_file().write_all(&read(DATABASE_FILE)))
        .unwrap();
    let database = Database::open(&copy, &database_key).unwrap();
    for (name, value) in records() {
        assert_eq!(
            database.get(name).unwrap().as_deref(),
            Some(&value),
            "{name}"
        );
    }
    assert_eq!(
        database.names_with_prefix("frozen.").unwrap().len(),
        records().len()
    );
}

/// Writes the fixture into `frozen/`. The files are created new, so the old
/// ones must be removed by hand first, and only for a deliberate policy change.
#[test]
#[ignore = "regenerates the frozen fixture; run only after a security review"]
fn regenerate_the_frozen_database() {
    let password = Password::for_set(PASSWORD).unwrap();
    let seed = mothers::seed_a().unwrap();
    let (root_key, wrapped_root, _protection) = with_environment(|environment| {
        create_password_only_with_seed(
            &password,
            &seed,
            &FixedClock,
            environment,
            &KeyProtectionCharter::mint(),
        )
        .unwrap()
    });
    let (database_key, wrapped_database) = create_database_key(&root_key).unwrap();

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(DATABASE_FILE);
    let database = Database::create(&path, &database_key).unwrap();
    for (name, value) in records() {
        database.put(name, &value).unwrap();
    }
    drop(database);

    for (name, bytes) in [
        (DATABASE_FILE, std::fs::read(&path).unwrap()),
        (ROOT_KEY_FILE, wrapped_root.to_bytes()),
        (DATABASE_KEY_FILE, wrapped_database.to_bytes().to_vec()),
    ] {
        create_new_private(&frozen_dir().join(name))
            .and_then(|file| file.into_file().write_all(&bytes))
            .unwrap();
    }
}
