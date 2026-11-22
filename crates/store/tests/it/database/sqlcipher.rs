// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` policy, the durability pragmas, secure deletion and the password change.

use super::support::keys::{MARKER, real_keys};
use super::support::oracle::{
    assert_the_oracle_reads_the_header, contains, decrypted_pages, key_hex,
};
use crate::shared::with_environment;
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::database_key::open_database_key;
use pigeon_crypto::local_protection::{change_password, unlock_password_only};
use pigeon_crypto::password::Password;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

/// Criterion 4: the file does not open without its key, and no plaintext of a
/// stored secret is in it.
#[test]
fn the_database_file_does_not_open_without_its_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys();
    let database = Database::create(&path, &key).unwrap();
    database.put("seed", MARKER).unwrap();
    drop(database);

    assert!(
        !contains(&std::fs::read(&path).unwrap(), MARKER),
        "no plaintext on disk"
    );
    // A plain SQLite connection, no key.
    let plain = crate::test_files::open_sqlite(&path).unwrap();
    let refused = plain.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    });
    assert_eq!(
        refused.unwrap_err().sqlite_error_code(),
        Some(rusqlite::ErrorCode::NotADatabase)
    );
    drop(plain);
    // Another profile's key.
    let (_, other_key, _) = real_keys();
    assert_eq!(
        Database::open(&path, &other_key)
            .err()
            .map(|e| e.to_string()),
        Some(StoreError::WrongDatabaseKey.to_string())
    );
    // Its own key.
    let reopened = Database::open(&path, &key).unwrap();
    assert_eq!(
        reopened.get("seed").unwrap().as_deref().map(Vec::as_slice),
        Some(MARKER)
    );
}

/// Criterion 5: the fixed policy is applied and reads back, on the bundled
/// `SQLCipher` (non-empty `cipher_version`).
#[test]
fn the_sqlcipher_policy_is_applied_and_reads_back() {
    let directory = tempfile::tempdir().unwrap();
    let (_, key, _) = real_keys();
    let database = Database::create(&directory.path().join("profile.db"), &key).unwrap();
    let version = database.pragma("cipher_version").unwrap();
    assert!(version.starts_with('4'), "SQLCipher 4, got {version:?}");
    for (pragma, expected) in [
        ("cipher_memory_security", "1"),
        ("cipher_log_level", "NONE"),
        ("secure_delete", "1"),
        ("journal_mode", "delete"),
        ("temp_store", "2"),
        ("synchronous", "3"),
        ("fullfsync", "1"),
    ] {
        assert!(
            database
                .pragma(pragma)
                .unwrap()
                .eq_ignore_ascii_case(expected),
            "{pragma}"
        );
    }
    database.put("x", b"y").unwrap();
    drop(database);
    let names: Vec<String> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["profile.db"], "no journal, no WAL left behind");
}

/// PS-882: durability against power loss. `synchronous=EXTRA` (3) and
/// `fullfsync=ON` (1) hold on the creating handle and again on every reopen.
#[test]
fn the_durability_pragmas_hold_on_create_and_on_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys();
    let created = Database::create(&path, &key).unwrap();
    assert_eq!(created.pragma("synchronous").unwrap(), "3");
    assert_eq!(created.pragma("fullfsync").unwrap(), "1");
    drop(created);
    let reopened = Database::open(&path, &key).unwrap();
    assert_eq!(reopened.pragma("synchronous").unwrap(), "3");
    assert_eq!(reopened.pragma("fullfsync").unwrap(), "1");
}

/// Criterion 5: a deleted secret is not in any decrypted page of the file.
/// The negative control (same oracle, `secure_delete` off) finds it.
#[test]
fn a_deleted_secret_cannot_be_recovered_from_the_file() {
    let directory = tempfile::tempdir().unwrap();
    let (_, key, _) = real_keys();
    let hex_key = key_hex(&key);

    let path = directory.path().join("profile.db");
    let database = Database::create(&path, &key).unwrap();
    database.put("keep", b"other data").unwrap();
    database.put("seed", MARKER).unwrap();
    database.delete("seed").unwrap();
    assert!(database.get("seed").unwrap().is_none());
    drop(database);
    let pages = decrypted_pages(&path, &hex_key);
    assert_the_oracle_reads_the_header(&pages);
    assert!(
        pages.iter().any(|page| contains(page, b"other data")),
        "the oracle sees live data"
    );
    assert!(
        !pages.iter().any(|page| contains(page, MARKER)),
        "the deleted secret is gone"
    );

    // Negative control: the same steps with secure_delete off leave it in a page.
    let control = directory.path().join("control.db");
    let connection = crate::test_files::open_sqlite(&control).unwrap();
    key.with_sqlcipher_key_statement(|statement| {
        connection
            .execute_batch(statement)
            .map_err(StoreError::from)
    })
    .unwrap();
    connection
        .execute_batch(
            "PRAGMA secure_delete = OFF; PRAGMA journal_mode = DELETE;
             CREATE TABLE records (name TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) WITHOUT ROWID;
             INSERT INTO records VALUES ('keep', CAST('other data' AS BLOB));",
        )
        .unwrap();
    connection
        .execute("INSERT INTO records VALUES ('seed', ?1)", [MARKER])
        .unwrap();
    connection
        .execute_batch("DELETE FROM records WHERE name = 'seed';")
        .unwrap();
    drop(connection);
    let pages = decrypted_pages(&control, &hex_key);
    assert_the_oracle_reads_the_header(&pages);
    assert!(
        pages.iter().any(|page| contains(page, MARKER)),
        "the oracle finds an undeleted copy"
    );
}

/// Criteria 3 and 4 end to end: the profile is the database plus its key
/// file; a password change replaces the key file only and the same database
/// key opens the same database.
#[test]
fn all_state_is_in_the_database_and_a_password_change_only_rewrites_the_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database_path = directory.path().join("profile.db");
    let files =
        KeyFiles::with_kdf_cost(&database_path, &PlatformFiles, test_cost::policy()).unwrap();
    let (_, key, key_file) = real_keys();
    let mut creation_lock = ProfileLock::acquire(&database_path).unwrap();
    files.create(&mut creation_lock, &key_file, None).unwrap();
    drop(creation_lock);
    let database = Database::create(&database_path, &key).unwrap();
    database.put("identity", MARKER).unwrap();
    drop(database);
    let database_bytes = std::fs::read(&database_path).unwrap();

    let old = Password::for_unlock("store test password").unwrap();
    let new = Password::for_set("a new store password").unwrap();
    let (stored, _) = files.read_for_unlock().unwrap();
    let rewrapped = with_environment(|environment| {
        change_password(&stored.root_key, &old, &new, environment).unwrap()
    });
    let mut profile_lock = ProfileLock::acquire(&database_path).unwrap();
    files
        .replace_root_key(&mut profile_lock, &rewrapped)
        .unwrap();
    drop(profile_lock);
    assert_eq!(
        std::fs::read(&database_path).unwrap(),
        database_bytes,
        "the database is untouched"
    );

    let (stored, locator) = files.read_for_unlock().unwrap();
    assert_eq!(locator, None);
    let unlocked = with_environment(|environment| {
        unlock_password_only(
            &stored.root_key,
            &Password::for_unlock("a new store password").unwrap(),
            RamPolicy::Checked,
            environment,
        )
        .unwrap()
    });
    let (root_key, _) = unlocked.into_parts();
    let database_key = open_database_key(&root_key, &stored.database_key).unwrap();
    let database = Database::open(&database_path, &database_key).unwrap();
    assert_eq!(
        database
            .get("identity")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(MARKER)
    );
    drop(database);

    let mut names: Vec<String> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    // The sidecar of the profile lock (PS-730) holds no data; it is never
    // deleted, and the loop below checks it holds no secret either.
    assert_eq!(
        names,
        ["profile.db", "profile.db.lock", "profile.db.rootkey"]
    );
    for name in names {
        assert!(!contains(
            &std::fs::read(directory.path().join(name)).unwrap(),
            MARKER
        ));
    }
}
