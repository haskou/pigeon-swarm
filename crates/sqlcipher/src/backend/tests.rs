// SPDX-License-Identifier: AGPL-3.0-only
//! The connect of the backend on real `SQLCipher` with a real key of the
//! password chain: the linked library, memory security before the key, the
//! cipher check, the policy read back on the keyed connection, the tables of
//! [`Tables::Create`] and [`Tables::Require`], a wrong key, and the attach
//! refusals of the connection the connect hands out (spec section 3.15.7).

use std::collections::BTreeSet;

use rusqlite::Connection;

use super::*;
use crate::limited::tests::{assert_attach_refused, attach_plaintext};
use crate::policy::tests::CIPHER_PINS;
use crate::test_fixture::{DATABASE_FILE, Profile, entries, real_key};

mod operation_tests;
mod page_tests;

/// `major.minor.patch` of a `SQLite` version text, as numbers: a text compare
/// would put `3.9.0` above `3.54.0`.
fn parse_version(text: &str) -> (u64, u64, u64) {
    let mut parts = text
        .split('.')
        .map(|part| part.parse::<u64>().expect("a number"));
    let mut next = || parts.next().expect("three parts");
    (next(), next(), next())
}

/// `directory` holds the database and nothing else: no target file, no
/// `-journal` of it.
fn assert_only_the_database(directory: &Path) {
    assert_eq!(
        entries(directory),
        BTreeSet::from([DATABASE_FILE.to_owned()]),
        "a statement left a file beside the database"
    );
}

/// The value of `pragma` on `backend`, through the check.
fn pragma(backend: &SqlCipherBackend, pragma: &'static str) -> String {
    backend.pragma(pragma).ok().expect("read the pragma")
}

#[test]
fn a_version_is_compared_by_number_and_not_by_text() {
    assert!(parse_version("3.9.0") < parse_version("3.54.0"));
    assert!(parse_version("3.53.4") < parse_version("3.54.0"));
    assert!(parse_version("3.54.1") >= parse_version("3.54.0"));
    assert!(parse_version("3.100.0") > parse_version("3.54.0"));
}

/// RUSTSEC-2026-0459: `SQLite` before 3.54.0 returns uninitialised page-cache
/// memory for a database opened beside a `-wal` file of another page size.
/// The version is read from a keyed connection, so it is the library the
/// backend links, and not a header constant, the lockfile or the crate
/// metadata.
#[test]
fn the_linked_sqlite_of_a_keyed_connection_is_3_54_0_or_later() {
    let profile = Profile::new("linked sqlite unit test password");
    let version: String = profile
        .connect()
        .below_the_check()
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .expect("sqlite_version");
    assert!(
        parse_version(&version) >= (3, 54, 0),
        "the linked SQLite is {version}, RUSTSEC-2026-0459 is fixed in 3.54.0"
    );
}

/// The `SQLCipher` build takes its cryptography from the vendored `OpenSSL`
/// and not from the libtomcrypt sources that `sqlcipher-src` also carries
/// (ADR 0006 section 2.3).
#[test]
fn the_cipher_provider_of_a_keyed_connection_is_openssl() {
    let profile = Profile::new("cipher provider unit test password");
    assert_eq!(pragma(&profile.connect(), "cipher_provider"), "openssl");
}

/// The process-wide setting is on before any key exists: a fresh connection
/// that was never keyed already reads it as on. The key step itself cannot
/// run without the `MemorySecurityOn` proof (a compile-time order), and the
/// connect checks it again first.
#[test]
fn memory_security_is_on_before_any_key_statement() {
    let proof = enable_memory_security()
        .ok()
        .expect("SQLCipher accepts the setting");
    let never_keyed = LimitedConnection::open_in_memory().ok().expect("in-memory");
    assert_eq!(
        read_pragma(never_keyed.connection(), "cipher_memory_security")
            .ok()
            .as_deref(),
        Some("1")
    );
    let _: fn(&Connection, &DatabaseKey, MemorySecurityOn) -> Result<(), Failure> = apply_key;
    let _ = proof;
}

/// The check of each connect switches the process-wide setting on by itself:
/// the bundled build has it off, and this test runs in a process of its own
/// (nextest), where no connect turned it on before.
#[test]
fn the_connect_check_turns_memory_security_on() {
    let connection = LimitedConnection::open_in_memory().ok().expect("in-memory");
    assert!(check_memory_security(connection.connection()).is_ok());
    assert_eq!(
        read_pragma(connection.connection(), "cipher_memory_security")
            .ok()
            .as_deref(),
        Some("1")
    );
}

/// The linked `SQLCipher` always reports a version, so the refusal of a plain
/// `SQLite` is driven here with the empty version it would report.
#[test]
fn a_library_without_a_cipher_version_is_refused_as_no_encryption() {
    assert_eq!(
        require_cipher("").err().map(|failure| failure.0),
        Some(BackendError::NoEncryption)
    );
}

#[test]
fn the_cipher_version_of_the_linked_library_is_accepted() {
    let connection = LimitedConnection::open_in_memory().ok().expect("in-memory");
    let version = read_pragma(connection.connection(), "cipher_version")
        .ok()
        .expect("read");
    assert_ne!(version, "");
    assert!(require_cipher(&version).is_ok());
}

/// The pins hold on the keyed connection of a created file and again on a
/// second connect.
#[test]
fn the_pinned_cipher_settings_read_back_on_a_keyed_connection() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    pigeon_test_support::files::write(&path, []).expect("the empty file");
    let key = real_key("cipher pin unit test password");
    let check = |backend: &SqlCipherBackend| {
        for pin in CIPHER_PINS {
            assert_eq!(pragma(backend, pin.pragma), pin.read_back, "{}", pin.pragma);
        }
    };
    check(&SqlCipherBackend::connect(&path, &key, Tables::Create).expect("create"));
    check(&SqlCipherBackend::connect(&path, &key, Tables::Require).expect("reconnect"));
}

/// The fixed policy is applied and reads back on the bundled `SQLCipher`
/// (non-empty `cipher_version`), and a write leaves no journal or WAL.
#[test]
fn the_sqlcipher_policy_is_applied_and_reads_back() {
    let profile = Profile::new("sqlcipher policy unit test password");
    let backend = profile.connect();
    let version = pragma(&backend, "cipher_version");
    assert!(version.starts_with('4'), "SQLCipher 4, got {version:?}");
    for (name, expected) in [
        ("cipher_memory_security", "1"),
        ("cipher_log_level", "NONE"),
        ("secure_delete", "1"),
        ("journal_mode", "delete"),
        ("temp_store", "2"),
        ("synchronous", "3"),
        ("fullfsync", "1"),
    ] {
        assert!(
            pragma(&backend, name).eq_ignore_ascii_case(expected),
            "{name}"
        );
    }
    let row = RawRow {
        seq: 1,
        tag: [7; TAG_LEN],
        value: Zeroizing::new(b"y".to_vec()),
    };
    assert!(backend.write_row("x", &row).is_ok());
    drop(backend);
    assert_only_the_database(profile.directory.path());
}

/// Durability against power loss: `synchronous=EXTRA` (3) and `fullfsync=ON`
/// (1) hold on the creating connection and again on every later one.
#[test]
fn the_durability_pragmas_hold_on_create_and_on_reconnect() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    pigeon_test_support::files::write(&path, []).expect("the empty file");
    let key = real_key("durability unit test password");
    for tables in [Tables::Create, Tables::Require] {
        let backend = SqlCipherBackend::connect(&path, &key, tables).expect("connect");
        assert_eq!(pragma(&backend, "synchronous"), "3", "{tables:?}");
        assert_eq!(pragma(&backend, "fullfsync"), "1", "{tables:?}");
    }
}

/// Spec section 3.3.10: a store connection authenticates every page (HMAC on),
/// keeps no plain header, and its status is good after the connect.
#[test]
fn the_keyed_connection_authenticates_every_page() {
    let profile = Profile::new("page authentication unit test password");
    let backend = profile.connect();
    assert_eq!(pragma(&backend, "cipher_use_hmac"), "1");
    assert_eq!(pragma(&backend, "cipher_plaintext_header_size"), "0");
    assert_eq!(pragma(&backend, "cipher_status"), "1");
}

/// A created file holds the two tables and the head of the empty set; a
/// connect with [`Tables::Require`] finds them.
#[test]
fn a_created_file_holds_the_tables_and_the_empty_head() {
    let profile = Profile::new("create tables unit test password");
    let backend = profile.connect();
    assert!(backend.read_head().ok() == Some(RawHead::EMPTY));
    assert_eq!(backend.names_with_prefix("").ok(), Some(Vec::new()));
}

/// A connect that requires the tables refuses an empty file and a file that
/// lacks one of them, and makes none: the file is not a store of a profile.
#[test]
fn a_connect_that_requires_the_tables_refuses_a_file_without_them() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    pigeon_test_support::files::write(&path, []).expect("the empty file");
    let key = real_key("require tables unit test password");
    let refused = SqlCipherBackend::connect(&path, &key, Tables::Require).err();
    assert_eq!(
        refused,
        Some(BackendError::RecordSetAuthentication),
        "an empty file"
    );

    for table in ["records", "record_set"] {
        let profile = Profile::new("one table unit test password");
        profile
            .connect()
            .below_the_check()
            .execute_batch(&format!("DROP TABLE {table}"))
            .expect("drop");
        assert_eq!(
            SqlCipherBackend::connect(&profile.path, &profile.key, Tables::Require).err(),
            Some(BackendError::RecordSetAuthentication),
            "no {table}"
        );
    }
}

/// A file keyed with another key does not open: the first read of a page
/// fails as "not a database", which the connect reports as
/// [`BackendError::KeyRefused`].
#[test]
fn a_connect_with_another_key_is_key_refused() {
    let profile = Profile::new("key refused unit test password");
    let other = real_key("another profile unit test password");
    assert_eq!(
        SqlCipherBackend::connect(&profile.path, &other, Tables::Require).err(),
        Some(BackendError::KeyRefused)
    );
}

/// The connect never creates the file: a missing one is a fault of the
/// opener, and the directory stays empty.
#[test]
fn a_connect_to_a_missing_file_creates_none() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    let key = real_key("missing file unit test password");
    assert_eq!(
        SqlCipherBackend::connect(&path, &key, Tables::Create).err(),
        Some(BackendError::Fault(Some(ffi::SQLITE_CANTOPEN)))
    );
    assert!(entries(directory.path()).is_empty());
}

#[test]
fn an_attach_on_a_created_file_is_refused_and_creates_no_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    pigeon_test_support::files::write(&path, []).expect("the empty file");
    let key = real_key("attach on create test password");
    let backend = SqlCipherBackend::connect(&path, &key, Tables::Create).expect("create");
    let target = directory.path().join("plaintext.db");

    assert_attach_refused(attach_plaintext(backend.below_the_check(), &target));
    assert!(!target.try_exists().expect("stat the target"));
    assert_only_the_database(directory.path());
}

#[test]
fn an_attach_on_a_live_connection_is_refused_and_creates_no_file() {
    let profile = Profile::new("attach on open test password");
    let backend = profile.connect();
    // A live connection: it has written and read a row before the attach.
    let row = RawRow {
        seq: 1,
        tag: [7; TAG_LEN],
        value: Zeroizing::new(b"value".to_vec()),
    };
    assert!(backend.write_row("record", &row).is_ok());
    assert!(backend.read_row("record").is_ok());
    let target = profile.directory.path().join("plaintext.db");

    assert_attach_refused(attach_plaintext(backend.below_the_check(), &target));
    assert!(!target.try_exists().expect("stat the target"));
    assert_only_the_database(profile.directory.path());
}

#[test]
fn a_vacuum_into_a_file_is_refused_and_creates_no_file() {
    let profile = Profile::new("vacuum into test password");
    let backend = profile.connect();
    let target = profile.directory.path().join("copy.db");
    let target_text = target.to_str().expect("a UTF-8 path");

    assert_attach_refused(
        backend
            .below_the_check()
            .execute("VACUUM INTO ?1", [target_text]),
    );
    assert!(!target.try_exists().expect("stat the target"));
    assert_only_the_database(profile.directory.path());
}

#[test]
fn a_plain_vacuum_is_refused() {
    let profile = Profile::new("plain vacuum test password");
    let backend = profile.connect();

    assert_attach_refused(backend.below_the_check().execute_batch("VACUUM"));
    assert_only_the_database(profile.directory.path());
}
