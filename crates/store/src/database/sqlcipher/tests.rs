// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` backend: the linked library, the order of a connect, the
//! policy and its read-back, and the one `cipher_status` check of every
//! operation.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use zeroize::Zeroizing;

use super::planting::{SqlCipherStore, failed_copy};
use super::policy::{MEMORY_SECURITY, POLICY, PragmaSetting, read_pragma, set_and_check};
use super::*;
use crate::database::Database;
use crate::database::conformance::{Planting, run_all};
use crate::test_fixture::real_keys;

/// A database created with a real key of the chain (Argon2id at the test
/// cost, then `create_database_key`), as every profile is.
fn keyed_database(directory: &Path) -> Database {
    let (_, database_key, _) = real_keys("database unit test password");
    Database::create(&directory.join("profile.db"), &database_key).expect("create database")
}

/// `major.minor.patch` of a `SQLite` version text, as numbers: a text
/// compare would put `3.9.0` above `3.54.0`.
fn parse_version(text: &str) -> (u64, u64, u64) {
    let mut parts = text
        .split('.')
        .map(|part| part.parse::<u64>().expect("a number"));
    let mut next = || parts.next().expect("three parts");
    (next(), next(), next())
}

#[test]
fn a_version_is_compared_by_number_and_not_by_text() {
    assert!(parse_version("3.9.0") < parse_version("3.54.0"));
    assert!(parse_version("3.53.4") < parse_version("3.54.0"));
    assert!(parse_version("3.54.1") >= parse_version("3.54.0"));
    assert!(parse_version("3.100.0") > parse_version("3.54.0"));
}

/// RUSTSEC-2026-0459: `SQLite` before 3.54.0 returns
/// uninitialised page-cache memory for a database opened beside a `-wal`
/// file of another page size. The version is read from the keyed
/// connection of a profile, so it is the library the store links, and not
/// a header constant, the lockfile or the crate metadata.
#[test]
fn the_linked_sqlite_of_a_keyed_connection_is_3_54_0_or_later() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = keyed_database(directory.path());
    let version: String = database
        .connection()
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .expect("sqlite_version");
    assert!(
        parse_version(&version) >= (3, 54, 0),
        "the linked SQLite is {version}, RUSTSEC-2026-0459 is fixed in 3.54.0"
    );
}

/// The `SQLCipher` build of the store takes its cryptography from the
/// vendored `OpenSSL` and not from the libtomcrypt sources that
/// `sqlcipher-src` also carries (ADR 0006 section 2.3).
#[test]
fn the_cipher_provider_of_a_keyed_connection_is_openssl() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = keyed_database(directory.path());
    assert_eq!(
        database
            .sqlcipher()
            .pragma("cipher_provider")
            .expect("cipher_provider"),
        "openssl"
    );
}

/// The process-wide setting is on before any
/// key exists: a fresh connection that was never keyed already reads it
/// as on. The key step itself cannot run without the `MemorySecurityOn`
/// proof (a compile-time order), and `connect` checks it again first.
#[test]
fn memory_security_is_on_before_any_key_statement() {
    let proof = enable_memory_security().expect("SQLCipher accepts the setting");
    let never_keyed = open_memory_connection().expect("in-memory");
    assert_eq!(
        read_pragma(&never_keyed, "cipher_memory_security").expect("read"),
        "1"
    );
    let _: fn(&Connection, &DatabaseKey, MemorySecurityOn) -> Result<(), StoreError> = apply_key;
    let _ = proof;
}

/// The check of each connect switches the process-wide setting on by
/// itself: the bundled build has it off, and this test runs in a process of
/// its own (nextest), where no connect turned it on before.
#[test]
fn the_connect_check_turns_memory_security_on() {
    let connection = open_memory_connection().expect("in-memory");
    check_memory_security(&connection).expect("the check");
    assert_eq!(
        read_pragma(&connection, "cipher_memory_security").expect("read"),
        "1"
    );
}

/// The linked `SQLCipher` always reports a version, so the refusal of a
/// plain `SQLite` is driven here with the empty version it would report.
#[test]
fn a_library_without_a_cipher_version_is_refused_as_no_encryption() {
    assert_eq!(require_cipher(""), Err(StoreError::NoEncryption));
}

#[test]
fn the_cipher_version_of_the_linked_library_is_accepted() {
    let connection = open_memory_connection().expect("in-memory");
    let version = read_pragma(&connection, "cipher_version").expect("read");
    assert_ne!(version, "");
    assert_eq!(require_cipher(&version), Ok(()));
}

#[test]
fn the_memory_security_setting_is_not_part_of_the_after_key_policy() {
    assert!(
        POLICY
            .iter()
            .all(|setting| setting.pragma != MEMORY_SECURITY.pragma)
    );
}

/// The policy entry of `pragma`.
fn policy_entry(pragma: &str) -> PragmaSetting {
    *POLICY
        .iter()
        .find(|setting| setting.pragma == pragma)
        .unwrap_or_else(|| panic!("{pragma} is not in POLICY"))
}

/// A value that reads back differently from what the policy expects
/// refuses the open (`BackendPolicyNotApplied`): the same check `apply_policy`
/// runs on every open, driven here with a wrong expectation for the
/// pragma, so a pragma that would not read back as set cannot pass.
fn mismatch_is_refused(pragma: &'static str) {
    let setting = PragmaSetting {
        read_back: "not-the-read-back",
        ..policy_entry(pragma)
    };
    let connection = open_memory_connection().expect("in-memory");
    let refused = set_and_check(&connection, &setting);
    assert!(
        matches!(refused, Err(StoreError::BackendPolicyNotApplied(name)) if name == pragma),
        "{pragma}: {refused:?}"
    );
}

/// Power loss: `EXTRA` also syncs the directory after
/// the rollback journal is deleted, so a committed change cannot come back
/// as the journal's old pages. `SQLite` reads `EXTRA` back as `3`.
#[test]
fn synchronous_is_extra_in_the_policy_and_reads_back_as_three() {
    let setting = policy_entry("synchronous");
    assert_eq!((setting.value, setting.read_back), ("EXTRA", "3"));
    let connection = open_memory_connection().expect("in-memory");
    set_and_check(&connection, &setting).expect("accepted");
}

#[test]
fn a_synchronous_value_that_does_not_read_back_refuses_the_open() {
    mismatch_is_refused("synchronous");
}

/// `fullfsync` makes `SQLite` ask macOS for `F_FULLFSYNC`; on other
/// platforms the flag is stored and read back but has no effect.
#[test]
fn fullfsync_is_on_in_the_policy_and_reads_back_as_one() {
    let setting = policy_entry("fullfsync");
    assert_eq!((setting.value, setting.read_back), ("ON", "1"));
    let connection = open_memory_connection().expect("in-memory");
    set_and_check(&connection, &setting).expect("accepted");
}

#[test]
fn a_fullfsync_value_that_does_not_read_back_refuses_the_open() {
    mismatch_is_refused("fullfsync");
}

/// The cipher settings a file of this build is written with, pinned after the
/// key and before the first page is read, each with the text it reads back.
const CIPHER_PINS: [PragmaSetting; 6] = [
    PragmaSetting {
        pragma: "cipher_page_size",
        value: "4096",
        read_back: "4096",
    },
    PragmaSetting {
        pragma: "cipher_hmac_algorithm",
        value: "HMAC_SHA512",
        read_back: "HMAC_SHA512",
    },
    PragmaSetting {
        pragma: "cipher_kdf_algorithm",
        value: "PBKDF2_HMAC_SHA512",
        read_back: "PBKDF2_HMAC_SHA512",
    },
    PragmaSetting {
        pragma: "kdf_iter",
        value: "256000",
        read_back: "256000",
    },
    PragmaSetting {
        pragma: "cipher_use_hmac",
        value: "ON",
        read_back: "1",
    },
    PragmaSetting {
        pragma: "cipher_plaintext_header_size",
        value: "0",
        read_back: "0",
    },
];

/// Every cipher setting is a row of the policy, with its value and its read
/// back, so a library whose defaults moved refuses the file instead of
/// reading it with other settings.
#[test]
fn the_cipher_settings_are_pinned_in_the_policy() {
    for pin in CIPHER_PINS {
        let setting = policy_entry(pin.pragma);
        assert_eq!(
            (setting.value, setting.read_back),
            (pin.value, pin.read_back),
            "{}",
            pin.pragma
        );
    }
}

/// The pins hold on the keyed connection of a created profile and again on
/// its reopen.
#[test]
fn the_pinned_cipher_settings_read_back_on_a_keyed_connection() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys("cipher pin unit test password");
    let created = Database::create(&path, &key).expect("create");
    let reopened_after = |database: &Database| {
        for pin in CIPHER_PINS {
            assert_eq!(
                database.sqlcipher().pragma(pin.pragma).expect("read"),
                pin.read_back,
                "{}",
                pin.pragma
            );
        }
    };
    reopened_after(&created);
    drop(created);
    reopened_after(&Database::open(&path, &key).expect("reopen"));
}

#[test]
fn a_cipher_setting_that_does_not_read_back_refuses_the_open() {
    for pin in CIPHER_PINS {
        mismatch_is_refused(pin.pragma);
    }
}

/// The fixed policy is applied and reads back, on the bundled
/// `SQLCipher` (non-empty `cipher_version`).
#[test]
fn the_sqlcipher_policy_is_applied_and_reads_back() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (_, key, _) = real_keys("sqlcipher policy unit test password");
    let database = Database::create(&directory.path().join("profile.db"), &key).expect("create");
    let version = database
        .sqlcipher()
        .pragma("cipher_version")
        .expect("cipher_version");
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
                .sqlcipher()
                .pragma(pragma)
                .expect("read")
                .eq_ignore_ascii_case(expected),
            "{pragma}"
        );
    }
    database.put("x", b"y").expect("put");
    drop(database);
    let names: Vec<String> = std::fs::read_dir(directory.path())
        .expect("read_dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names, ["profile.db"], "no journal, no WAL left behind");
}

/// Durability against power loss. `synchronous=EXTRA` (3) and
/// `fullfsync=ON` (1) hold on the creating handle and again on every reopen.
#[test]
fn the_durability_pragmas_hold_on_create_and_on_reopen() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys("durability unit test password");
    let created = Database::create(&path, &key).expect("create");
    assert_eq!(
        created.sqlcipher().pragma("synchronous").expect("read"),
        "3"
    );
    assert_eq!(created.sqlcipher().pragma("fullfsync").expect("read"), "1");
    drop(created);
    let reopened = Database::open(&path, &key).expect("reopen");
    assert_eq!(
        reopened.sqlcipher().pragma("synchronous").expect("read"),
        "3"
    );
    assert_eq!(reopened.sqlcipher().pragma("fullfsync").expect("read"), "1");
}

/// The rows of the page tests: 8 values of 1000 bytes (one overflow page
/// each) and 4 of 5000 bytes (a chain of two).
fn page_rows() -> Vec<(String, Vec<u8>)> {
    (0..8)
        .map(|row| (format!("row-1000-{row:02}"), 1000))
        .chain((0..4).map(|row| (format!("row-5000-{row:02}"), 5000)))
        .enumerate()
        .map(|(index, (name, length))| {
            let byte = u8::try_from(index).expect("small") + 1;
            (name, vec![byte; length])
        })
        .collect()
}

/// Spec section 3.3.10: a store connection authenticates every page (HMAC on) and keeps no
/// plain header, and its status is good after the open and after a full read.
#[test]
fn the_store_connection_authenticates_every_page() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys("page authentication unit test password");
    let rows = page_rows();
    let created = Database::create(&path, &key).expect("create");
    for (name, value) in &rows {
        created.put(name, value).expect("put");
    }
    drop(created);
    let database = Database::open(&path, &key).expect("open");
    let backend = database.sqlcipher();
    assert_eq!(backend.pragma("cipher_use_hmac").expect("read"), "1");
    assert_eq!(
        backend
            .pragma("cipher_plaintext_header_size")
            .expect("read"),
        "0"
    );
    assert_eq!(
        backend.pragma("cipher_status").expect("read"),
        "1",
        "after open"
    );
    for (name, value) in &rows {
        assert_eq!(
            database
                .get(name)
                .expect("get")
                .as_deref()
                .map(Vec::as_slice),
            Some(value.as_slice())
        );
    }
    assert_eq!(
        database.names_with_prefix("row-").expect("names").len(),
        rows.len()
    );
    assert_eq!(
        database.sqlcipher().pragma("cipher_status").expect("read"),
        "1",
        "after a full read"
    );
}

/// A profile whose root page of `records` fails its HMAC (in a copy beside
/// it), and the key that opens it.
struct FailedPage {
    _directory: tempfile::TempDir,
    path: PathBuf,
    key: DatabaseKey,
}

impl FailedPage {
    /// A profile with the rows of [`page_rows`] and its failed copy.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db");
        let (_, key, _) = real_keys("failed page unit test password");
        let database = Database::create(&path, &key).expect("create");
        for (name, value) in page_rows() {
            database.put(&name, &value).expect("put");
        }
        drop(database);
        Self {
            path: failed_copy(&path, &key),
            _directory: directory,
            key,
        }
    }

    /// A connected backend on the copy whose connection has read the failed
    /// page below the check, so its `cipher_status` is `0` from then on;
    /// `in_transaction` opens a write transaction on it first.
    fn poisoned(&self, in_transaction: bool) -> SqlCipherBackend {
        let backend =
            SqlCipherBackend::connect(&self.path, &self.key, Tables::Require).expect("connect");
        let connection = backend.connection();
        if in_transaction {
            connection.execute_batch("BEGIN IMMEDIATE").expect("begin");
        }
        let _answer = connection.query_row("SELECT count(*) FROM records", [], |row| {
            row.get::<_, i64>(0)
        });
        assert_eq!(
            read_pragma(connection, "cipher_status").expect("status"),
            "0",
            "the failed page was read"
        );
        backend
    }
}

/// The walk of a range (ADR 0021 section 2.6.2, "How the caps and the delivery
/// states are read"): one search on the primary key from the lower bound, rows
/// in key order with no sort, and the end of the range checked in code on the
/// name. The statement reads each name and the stored length of its value
/// (`length()` of a blob reads no content), and its program holds no comparison
/// of a whole row with a bound (`IdxGE`, `IdxGT`, `IdxLE`, `IdxLT`): the
/// records table keeps no rowid, so such a comparison loads the whole row of a
/// large value, overflow pages included, and a range end checked that way costs
/// the bytes of the range.
#[test]
fn the_walk_of_a_range_reads_names_and_value_lengths_from_one_search_and_compares_no_row() {
    let connection = open_memory_connection().expect("in-memory");
    connection.execute_batch(SCHEMA).expect("schema");
    let statement = connection.prepare(NAMES_FROM).expect("prepare");
    assert_eq!(
        statement.column_names().collect::<Vec<_>>(),
        ["name", "length(value)"],
        "the walk reads the name and the length of the value"
    );
    drop(statement);
    let plan: Vec<String> = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {NAMES_FROM}"))
        .expect("plan")
        .query_map(["a"], |row| row.get::<_, String>(3))
        .expect("plan rows")
        .collect::<Result<_, _>>()
        .expect("plan rows");
    assert_eq!(
        plan,
        ["SEARCH records USING PRIMARY KEY (name>?)"],
        "one search on the primary key, no scan, no temporary b-tree"
    );
    let opcodes: Vec<String> = connection
        .prepare(&format!("EXPLAIN {NAMES_FROM}"))
        .expect("program")
        .query_map(["a"], |row| row.get::<_, String>(1))
        .expect("program rows")
        .collect::<Result<_, _>>()
        .expect("program rows");
    assert!(
        opcodes.iter().any(|opcode| opcode == "SeekGE"),
        "{opcodes:?}"
    );
    for compare in ["IdxGE", "IdxGT", "IdxLE", "IdxLT"] {
        assert!(
            !opcodes.iter().any(|opcode| opcode == compare),
            "{compare} in {opcodes:?}"
        );
    }
}

/// The end of a prefix is the first string after every string under it.
#[test]
fn the_end_of_a_prefix_is_its_last_character_one_higher() {
    assert_eq!(prefix_end("outbox.q.v1.").as_deref(), Some("outbox.q.v1/"));
    assert_eq!(prefix_end("a").as_deref(), Some("b"));
    assert_eq!(prefix_end("ab\u{10FFFF}").as_deref(), Some("ac"));
    assert_eq!(prefix_end("\u{D7FF}").as_deref(), Some("\u{E000}"));
    assert_eq!(prefix_end("\u{10FFFF}"), None);
    assert_eq!(prefix_end(""), None);
}

/// The one range helper of the store ends a dotted prefix at `/` and holds
/// exactly the names that start with the prefix.
#[test]
fn the_range_of_a_dotted_prefix_ends_at_the_slash_and_holds_only_its_names() {
    let (first, end) = crate::database::range_of_prefix("grant.v1.ab.");
    assert_eq!(
        (first.as_str(), end.as_str()),
        ("grant.v1.ab.", "grant.v1.ab/")
    );
    for under in ["grant.v1.ab.", "grant.v1.ab.00", "grant.v1.ab.\u{10FFFF}"] {
        assert!(first.as_str() <= under && under < end.as_str(), "{under}");
    }
    for outside in [
        "grant.v1.ab",
        "grant.v1.ab/",
        "grant.v1.aba",
        "grant.v1.ac.",
    ] {
        assert!(
            outside < first.as_str() || outside >= end.as_str(),
            "{outside}"
        );
    }
}

/// A prefix with no end has an empty range, so nothing is read or removed.
#[test]
fn the_range_of_a_prefix_with_no_end_is_empty() {
    let (first, end) = crate::database::range_of_prefix("");
    assert_eq!(first, end);
}

/// One call of the backend, with whether it needs an open transaction; `Ok`
/// carries nothing, so a value it returned is never compared.
type Operation = (
    &'static str,
    bool,
    fn(&SqlCipherBackend) -> Result<(), StoreError>,
);

/// The thirteen operations of the port and `pragma`, each through the one
/// check of `checked.rs`.
const OPERATIONS: [Operation; 14] = [
    ("read_row", false, |backend| {
        backend.read_row("row-1000-00").map(drop)
    }),
    ("rows_in_range", false, |backend| {
        backend.rows_in_range("row-", "row.").map(drop)
    }),
    ("names_with_prefix", false, |backend| {
        backend.names_with_prefix("row-").map(drop)
    }),
    ("sum_value_lengths", false, |backend| {
        backend.sum_value_lengths("row-", "row.").map(drop)
    }),
    ("scan_set", false, |backend| backend.scan_set().map(drop)),
    ("read_head", false, |backend| backend.read_head().map(drop)),
    ("write_row", false, |backend| {
        backend.write_row(
            "row-new",
            &RawRow {
                seq: 1,
                tag: [7; TAG_LEN],
                value: Zeroizing::new(vec![1]),
            },
        )
    }),
    ("remove_row", false, |backend| {
        backend.remove_row("row-1000-00").map(drop)
    }),
    ("remove_range", false, |backend| {
        backend.remove_range("row-", "row.").map(drop)
    }),
    ("write_head", false, |backend| {
        backend.write_head(&RawHead::EMPTY)
    }),
    ("begin", false, SqlCipherBackend::begin),
    ("commit", true, SqlCipherBackend::commit),
    ("rollback", true, SqlCipherBackend::rollback),
    ("pragma", false, |backend| {
        backend.pragma("cipher_provider").map(drop)
    }),
];

/// The negative control of the one check (ADR 0028 section 2.1, rule 2,
/// layer 1): on a connection that read a page whose HMAC failed, every
/// operation returns [`StoreError::ContainerAuthentication`] and no value,
/// including those whose own statement reads no failed page (the head, a
/// commit). A check removed from `Checked::run` lets them pass.
#[test]
fn every_operation_on_a_connection_that_read_a_failed_page_is_container_authentication() {
    let failed = FailedPage::new();
    for (name, in_transaction, operation) in OPERATIONS {
        let backend = failed.poisoned(in_transaction);
        assert_eq!(
            operation(&backend),
            Err(StoreError::ContainerAuthentication),
            "{name}"
        );
    }
}

/// The positive twin: the same operations on a connection to the file before
/// the flip all succeed, so the refusals above come from the failed page.
#[test]
fn every_operation_on_a_connection_with_no_failed_page_succeeds() {
    let failed = FailedPage::new();
    let original = failed.path.with_file_name("profile.db");
    for (name, in_transaction, operation) in OPERATIONS {
        let backend =
            SqlCipherBackend::connect(&original, &failed.key, Tables::Require).expect("connect");
        if in_transaction {
            backend.begin().expect("begin");
        }
        assert_eq!(operation(&backend), Ok(()), "{name}");
        // Ends the transaction `begin` opened; outside one it does nothing.
        backend.rollback().expect("rollback");
    }
}

/// A transaction on a connection that already read a failed page is refused
/// at its `begin`, after `BEGIN IMMEDIATE` ran: the guard rolls that write
/// transaction back at once, so its lock does not block every other writer of
/// the profile until the handle drops.
#[test]
fn a_transaction_refused_at_its_begin_leaves_no_write_transaction_open() {
    let failed = FailedPage::new();
    let database = Database {
        backend: Box::new(failed.poisoned(false)),
        keys: failed.key.record_keys().expect("record keys"),
    };
    assert_eq!(
        database.transaction(|_| Ok::<_, StoreError>(())),
        Err(StoreError::ContainerAuthentication)
    );
    assert!(
        database.connection().is_autocommit(),
        "the write transaction of the refused begin is still open"
    );
}

/// The conformance suite of the port on the product backend (ADR 0028
/// section 2.1); the page cases stay the tests above and in `record_set`.
#[test]
fn the_sqlcipher_backend_passes_the_conformance_suite() {
    let (_, key, _) = real_keys("sqlcipher conformance unit test password");
    run_all(
        &|| Box::new(SqlCipherStore::new(&key)) as Box<dyn Planting + '_>,
        &key,
    );
}
