// SPDX-License-Identifier: AGPL-3.0-only
//! The file without its key, secure deletion and the password change; the policy and the
//! durability pragmas are unit tests of the `SQLCipher` backend, the crate
//! `pigeon-sqlcipher` (`crates/sqlcipher/src/backend/tests.rs`).

use super::support::keys::{MARKER, PAGE_SIZE, RESERVE, real_keys};
use super::support::oracle::{
    assert_the_oracle_reads_the_header, contains, decrypted_pages, key_hex,
};
use crate::shared::{self, with_environment};
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::database_key::open_database_key;
use pigeon_crypto::local_protection::{change_password, unlock_password_only_for_tests};
use pigeon_crypto::password::Password;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_sqlcipher::{BackendError, TestValue, open_unkeyed_for_a_test};
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

/// The file does not open without its key, and no plaintext of a
/// stored secret is in it.
#[test]
fn the_database_file_does_not_open_without_its_key() {
    let directory = tempfile::tempdir().unwrap();
    let (_, key, _) = real_keys();
    let (path, database) = shared::new_database(&directory, &key);
    database.put("seed", MARKER).unwrap();
    drop(database);

    assert!(
        !contains(&std::fs::read(&path).unwrap(), MARKER),
        "no plaintext on disk"
    );
    // A plain SQLite connection, no key: the first read is "not a database"
    // (`SQLITE_NOTADB`, 26).
    let plain = open_unkeyed_for_a_test(&path).unwrap();
    let refused = plain.query_for_a_test("SELECT count(*) FROM sqlite_master", &[]);
    assert_eq!(refused.err(), Some(BackendError::Fault(Some(26))));
    drop(plain);
    // Another profile's key.
    let (_, other_key, _) = real_keys();
    assert_eq!(
        Database::open(&path, &other_key)
            .err()
            .map(|e| e.to_string()),
        Some(StoreError::KeyRefused.to_string())
    );
    // Its own key.
    let reopened = Database::open(&path, &key).unwrap();
    assert_eq!(
        reopened.get("seed").unwrap().as_deref().map(Vec::as_slice),
        Some(MARKER)
    );
}

/// A deleted secret is not in any decrypted page of the file.
/// The negative control (same oracle, `secure_delete` off) finds it.
#[test]
fn a_deleted_secret_cannot_be_recovered_from_the_file() {
    let directory = tempfile::tempdir().unwrap();
    let (_, key, _) = real_keys();
    let hex_key = key_hex(&key);

    let (path, database) = shared::new_database(&directory, &key);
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
    pigeon_test_support::files::write(&control, []).unwrap();
    let connection = open_unkeyed_for_a_test(&control).unwrap();
    key.with_sqlcipher_key_statement(|statement| {
        connection.query_for_a_test(statement, &[]).map(drop)
    })
    .unwrap();
    for statement in [
        "PRAGMA secure_delete = OFF",
        "PRAGMA journal_mode = DELETE",
        "CREATE TABLE records (name TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) WITHOUT ROWID",
        "INSERT INTO records VALUES ('keep', CAST('other data' AS BLOB))",
    ] {
        connection.query_for_a_test(statement, &[]).unwrap();
    }
    connection
        .execute_for_a_test(
            "INSERT INTO records VALUES ('seed', ?1)",
            &[TestValue::Blob(MARKER.to_vec())],
        )
        .unwrap();
    connection
        .execute_for_a_test("DELETE FROM records WHERE name = 'seed'", &[])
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
    files
        .create(
            &mut creation_lock,
            &key_file,
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    drop(creation_lock);
    let database = Database::create(&database_path, &key).unwrap();
    database.put("identity", MARKER).unwrap();
    drop(database);
    let database_bytes = std::fs::read(&database_path).unwrap();

    let old = Password::for_unlock("store test password").unwrap();
    let new = Password::for_set("a new store password").unwrap();
    let (stored, _) = files.read_for_unlock().unwrap();
    let rewrapped = with_environment(|environment| {
        change_password(
            &stored.root_key,
            &old,
            &new,
            environment,
            &KeyProtectionCharter::mint(),
        )
        .unwrap()
    });
    let mut profile_lock = ProfileLock::acquire(&database_path).unwrap();
    files
        .replace_root_key(&mut profile_lock, &rewrapped, &KeyProtectionCharter::mint())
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
        unlock_password_only_for_tests(
            &stored.root_key,
            &Password::for_unlock("a new store password").unwrap(),
            RamPolicy::Checked,
            environment,
        )
        .unwrap()
    });
    let (root_key, _) = unlocked.into_parts(&KeyProtectionCharter::mint());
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
    // The sidecar of the profile lock holds no data; it is never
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

/// The page HMAC of the local
/// database holds, on every kind of page. A real `SQLCipher` file is read with
/// the right key after (a) one page is copied over another page and (b) one byte
/// of a page is flipped, in its ciphertext, in its IV and in its HMAC. Every
/// such read fails with `StoreError::ContainerAuthentication` and returns no row; the
/// file as written reads every row. Three files: 120 rows of 200 bytes (every
/// page is a b-tree page), 64 rows of 1000 bytes (each row has an overflow page)
/// and 16 rows of 5000 bytes (each row has a chain of two). A bad page 1 is a
/// different failure: the header is not plain in this store (no plaintext header
/// size), so it fails the open as `KeyRefused`.
#[test]
fn a_page_copied_over_another_page_or_one_flipped_byte_fails_the_read_with_the_right_key() {
    for (rows, value_len) in [(120, 200), (64, 1000), (16, 5000)] {
        every_tampered_page_fails_the_read(rows, value_len);
    }
}

/// The sweep of one file of `rows` rows of `value_len` bytes.
fn every_tampered_page_fails_the_read(rows: usize, value_len: usize) {
    let directory = tempfile::tempdir().unwrap();
    let (_, key, _) = real_keys();
    let value = |row: usize| vec![u8::try_from(row % 250).unwrap() + 1; value_len];
    let (path, database) = shared::new_database(&directory, &key);
    for row in 0..rows {
        database.put(&format!("row-{row:03}"), &value(row)).unwrap();
    }
    drop(database);
    let original = std::fs::read(&path).unwrap();
    let pages = original.len() / PAGE_SIZE;
    assert_eq!(original.len() % PAGE_SIZE, 0, "whole pages");
    assert!(pages >= 6, "several pages, got {pages}");
    let what = format!("{rows} rows of {value_len} bytes");

    // Opens `bytes` as the database of the profile and reads every row.
    let read_all = |bytes: &[u8]| -> Result<Vec<Vec<u8>>, StoreError> {
        let copy = directory.path().join("copy.db");
        pigeon_test_support::files::write(&copy, bytes).unwrap();
        let database = Database::open(&copy, &key)?;
        database
            .names_with_prefix("row-")?
            .iter()
            .map(|name| Ok(database.get(name)?.expect("a listed row").to_vec()))
            .collect()
    };
    let expected: Vec<Vec<u8>> = (0..rows).map(value).collect();
    assert_eq!(
        read_all(&original).unwrap(),
        expected,
        "control: every row of {what}"
    );

    let refused = Err(StoreError::ContainerAuthentication);
    let page = |index: usize| index * PAGE_SIZE..(index + 1) * PAGE_SIZE;
    // Page index 0 holds the header; every other page is a b-tree page or an
    // overflow page of a row.
    for target in 1..pages {
        // (a) The page after it (the first page for the last one) over it.
        let source = if target + 1 < pages { target + 1 } else { 1 };
        let mut copied = original.clone();
        copied.copy_within(page(source), page(target).start);
        assert_ne!(copied, original, "page {source} differs from page {target}");
        assert_eq!(
            read_all(&copied),
            refused,
            "{what}: page {source} copied over page {target}"
        );
        // (b) One byte of the ciphertext, of the IV, of the HMAC. A page ends
        // with the 80-byte reserve: IV (16 bytes), then the HMAC.
        for (part, offset) in [
            ("ciphertext", 100),
            ("IV", PAGE_SIZE - RESERVE + 3),
            ("HMAC", PAGE_SIZE - 1),
        ] {
            let mut flipped = original.clone();
            flipped[page(target).start + offset] ^= 0x01;
            assert_eq!(
                read_all(&flipped),
                refused,
                "{what}: a byte of the {part} of page {target}"
            );
        }
    }

    // The header page: no read is possible, the open itself fails.
    let mut header = original.clone();
    header[100] ^= 0x01;
    assert_eq!(read_all(&header), Err(StoreError::KeyRefused), "{what}");
}
