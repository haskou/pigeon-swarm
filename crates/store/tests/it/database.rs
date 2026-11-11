// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` database with real keys (PS-021 criteria 3, 4 and 5).
//!
//! Every key here comes from the real chain: `create_password_only` (Argon2id
//! at the test cost of ADR 0002 section 2.3, AES-256-GCM) then `create_database_key`. The "deleted secrets
//! cannot be recovered" oracle decrypts every page of the file with the
//! `openssl` command of the `./dev` image, independently of `SQLCipher`
//! (producer decision D1 on PS-021), and its negative control shows the same
//! oracle does find the secret when `secure_delete` is off.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::kdf::{RamPolicy, UnlockBudget};
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::factor_modes::os_keychain::create_with_os_keychain;
use pigeon_crypto::local_protection::factor_modes::{FactorAccess, unlock_with_factor};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UnlockedKind, UpgradeGate, WrappedRootKey,
    change_password, create_password_only, unlock_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_platform::capability::Presence;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::key_files::{
    AttemptList, AttemptOrigin, KeyFileTarget, ReadError, RecordAttemptError, SiblingFile,
    StagingPromotion, TargetRole,
};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, T1Value,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{
    FileSystem, KeyFile, KeyFiles, Locator, PlatformFiles, SupersededName,
};

/// `<db>.locator-<kk>`, derived here from the database path by the names of
/// ADR 0008 section 2.10: the store hands out the path of no key file (PS-862,
/// PS-865), so no other module can rewrite or remove one by its raw path. The
/// test directories hold no symlink, so the path as spelled is the canonical
/// one the store names the files after.
fn locator_path(database: &Path, kind: u8) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(format!(".locator-{kind:02x}"));
    PathBuf::from(name)
}

/// `SQLCipher` 4 defaults (asserted from the decrypted header below).
const PAGE_SIZE: usize = 4096;
const RESERVE: usize = 80;
const SALT_LEN: usize = 16;
const IV_LEN: usize = 16;
const MARKER: &[u8] = b"PS021-SECRET-MARKER-0f1e2d3c4b5a69788796a5b4c3d2e1f0";

/// Unknown memory: no advisory check and never a raise.
struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

fn with_environment<R>(run: impl FnOnce(&UnlockEnvironment<'_>) -> R) -> R {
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
        kdf_cost: test_cost::policy(),
    };
    run(&environment)
}

/// A root key and a database key from the real chain.
fn real_keys() -> (RootKey, DatabaseKey, KeyFile) {
    let password = Password::for_set("store test password").unwrap();
    let (root_key, wrapped_root) =
        with_environment(|environment| create_password_only(&password, environment).unwrap());
    let (database_key, wrapped_database) = create_database_key(&root_key).unwrap();
    let key_file = KeyFile {
        root_key: wrapped_root,
        database_key: wrapped_database,
    };
    (root_key, database_key, key_file)
}

/// The 64 hex digits of the raw key, read through the only way out of the
/// secret type (test code only).
fn key_hex(key: &DatabaseKey) -> String {
    let mut hex = String::new();
    key.with_sqlcipher_key_statement(|statement| {
        hex.push_str(&statement[16..80]);
        Ok::<(), StoreError>(())
    })
    .unwrap();
    hex
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// AES-256-CBC of one page by `openssl enc`, outside `SQLCipher`.
fn openssl_decrypt(key_hex: &str, iv: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args([
            "enc",
            "-d",
            "-aes-256-cbc",
            "-nopad",
            "-K",
            key_hex,
            "-iv",
            &hex(iv),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the openssl command of the ./dev image");
    child.stdin.take().unwrap().write_all(ciphertext).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "openssl: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Every page of `path` decrypted (`SQLCipher` 4 layout: page 1 starts with
/// the 16-byte salt; each page ends with an 80-byte reserve whose first 16
/// bytes are the CBC IV).
fn decrypted_pages(path: &Path, key_hex: &str) -> Vec<Vec<u8>> {
    let file = std::fs::read(path).unwrap();
    assert_eq!(file.len() % PAGE_SIZE, 0, "whole pages");
    file.chunks(PAGE_SIZE)
        .enumerate()
        .map(|(index, page)| {
            let start = if index == 0 { SALT_LEN } else { 0 };
            let end = PAGE_SIZE - RESERVE;
            openssl_decrypt(key_hex, &page[end..end + IV_LEN], &page[start..end])
        })
        .collect()
}

/// The oracle reads the SQLite header correctly: page size 4096 and an
/// 80-byte reserve at the offsets of the SQLite file format (bytes 16-17, 20),
/// counted from the start of page 1 (the decrypted part starts at byte 16).
fn assert_the_oracle_reads_the_header(pages: &[Vec<u8>]) {
    let header = &pages[0];
    assert_eq!(&header[..2], &[0x10, 0x00], "page size 4096");
    assert_eq!(header[4], 80, "reserve bytes");
    assert_eq!(&header[5..8], &[64, 32, 32], "fixed payload fractions");
}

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
    let plain = rusqlite::Connection::open(&path).unwrap();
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

/// PS-882: commit cost report. Not a pass/fail test (`--ignored
/// --nocapture`). One database file per setting, each keyed like the store
/// keys it, written with 300 autocommit inserts of a 64-byte value (one
/// commit each), the two settings interleaved over 5 rounds so that drift of
/// the disk hits both alike: the old policy (`synchronous=FULL`,
/// `fullfsync=OFF`) against the new one (`EXTRA`, `ON`). Set `TMPDIR` to a
/// disk-backed path (`/tmp` may be a memory file system). The card records
/// the numbers.
#[test]
#[ignore = "measurement, run by hand"]
fn commit_cost_report() {
    const COMMITS: u32 = 300;
    const ROUNDS: u32 = 5;
    let directory = tempfile::tempdir().unwrap();
    let (_, key, _) = real_keys();
    let connect = |name: &str, synchronous: &str, fullfsync: &str| {
        let connection = rusqlite::Connection::open(directory.path().join(name)).unwrap();
        key.with_sqlcipher_key_statement(|statement| {
            connection
                .execute_batch(statement)
                .map_err(StoreError::from)
        })
        .unwrap();
        connection
            .execute_batch(&format!(
                "PRAGMA secure_delete = ON; PRAGMA journal_mode = DELETE; PRAGMA temp_store = MEMORY; \
                 PRAGMA synchronous = {synchronous}; PRAGMA fullfsync = {fullfsync}; \
                 CREATE TABLE records (name TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) WITHOUT ROWID;"
            ))
            .unwrap();
        connection
    };
    let old_policy = connect("old.db", "FULL", "OFF");
    let new_policy = connect("new.db", "EXTRA", "ON");
    let write_commits = |connection: &rusqlite::Connection, round: u32| {
        let started = std::time::Instant::now();
        for index in 0..COMMITS {
            connection
                .execute(
                    "INSERT INTO records (name, value) VALUES (?1, ?2)",
                    (format!("record-{round}-{index}"), [7_u8; 64]),
                )
                .unwrap();
        }
        started.elapsed().as_micros() / u128::from(COMMITS)
    };
    println!("COMMIT_COST dir={}", directory.path().display());
    for round in 0..ROUNDS {
        let old = write_commits(&old_policy, round);
        let new = write_commits(&new_policy, round);
        println!(
            "COMMIT_COST round={round} commits={COMMITS} old_FULL_OFF_per_commit_us={old} new_EXTRA_ON_per_commit_us={new}"
        );
    }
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
    let connection = rusqlite::Connection::open(&control).unwrap();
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

/// The real file system, counting the removals (card PS-247) and every
/// operation, reads included (card PS-862).
#[derive(Default)]
struct CountingFiles {
    removals: Cell<usize>,
    operations: Cell<usize>,
}

impl CountingFiles {
    fn count(&self) {
        self.operations.set(self.operations.get() + 1);
    }
}

impl FileSystem for CountingFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.count();
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.count();
        self.removals.set(self.removals.get() + 1);
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        self.count();
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.count();
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.count();
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        self.count();
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// The kind token of a real unlock of `key_file` (password only, kind `0x20`).
fn unlocked_kind_of(key_file: &KeyFile) -> UnlockedKind {
    let unlocked = with_environment(|environment| {
        unlock_password_only(
            &key_file.root_key,
            &Password::for_unlock("store test password").unwrap(),
            RamPolicy::Checked,
            environment,
        )
        .unwrap()
    });
    assert_eq!(unlocked.kind().id(), key_file.factor_kind());
    unlocked.kind()
}

/// A structurally valid key file of hardware kind `macos-se` (`0x01`): its
/// wrap never opens, it only names the kind (the layout of PS-021).
fn hardware_key_file() -> KeyFile {
    let mut bytes = vec![1, 0x01, 0x01, 0, 1, 0x13];
    bytes.extend_from_slice(&262_144_u32.to_le_bytes());
    bytes.extend_from_slice(&3_u32.to_le_bytes());
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(&[0x01; 16]);
    bytes.extend_from_slice(&[0xaa; 12 + 48]);
    KeyFile {
        root_key: WrappedRootKey::from_bytes(&bytes).unwrap(),
        database_key: WrappedDatabaseKey::from_bytes(&[1; 61]).unwrap(),
    }
}

/// ADR 0008 section 2.10 (card PS-247): after a real unlock of a password-only
/// key file, the stray locators a crashed kind change left behind go, with the
/// kind taken from the unlock itself. The stray T1 locator is canonical: its
/// name is listed first, then it goes (card PS-843, the flip of holder
/// SL-HOLD-PS843-r2 4/6).
#[test]
fn the_locators_of_other_kinds_go_only_after_an_unlock_under_the_stored_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy()).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let (_, _, key_file) = real_keys();
    files.create(&mut profile_lock, &key_file, None).unwrap();
    std::fs::write(locator_path(&database, 0x01), b"left by a crash").unwrap();
    plant_t1_locator(&database, &t1_name(1));

    files
        .remove_other_locators(&mut profile_lock, unlocked_kind_of(&key_file))
        .unwrap();
    assert!(!locator_path(&database, 0x01).exists());
    assert!(!locator_path(&database, 0x10).exists());
    assert_eq!(listed(&database), [(SUPERSEDED, t1_name(1))]);
}

/// Card PS-247 criterion 1: an unlock token of another kind (here a real
/// password-only unlock of another profile) cannot delete the hardware
/// locator of a `macos-se` profile, nor its stray T1 locator: the call is
/// refused before any removal.
#[test]
fn a_token_of_another_kind_cannot_delete_a_hardware_locator() {
    let directory = tempfile::tempdir().unwrap();
    let counting = CountingFiles::default();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &counting, test_cost::policy()).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    files
        .create(
            &mut profile_lock,
            &hardware_key_file(),
            Some(&Locator::new(0x01, vec![0x01; 284]).unwrap()),
        )
        .unwrap();
    std::fs::write(locator_path(&database, 0x10), b"left by a crash").unwrap();
    let (_, _, other_profile) = real_keys();

    assert_eq!(
        files.remove_other_locators(&mut profile_lock, unlocked_kind_of(&other_profile)),
        Err(StoreError::UnlockTokenMismatch)
    );
    assert_eq!(counting.removals.get(), 0, "nothing removed");
    assert!(
        locator_path(&database, 0x01).exists(),
        "hardware locator kept"
    );
    assert!(locator_path(&database, 0x10).exists());
}

/// Card PS-841 (SL-PS247 follow-up F1): a token of the right kind from
/// another key file (here a real password-only unlock of another profile, kind
/// `0x20` like the stored one) removes nothing: the call is refused before any
/// removal and the stray locators stay.
#[test]
fn a_token_of_another_key_file_of_the_same_kind_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let counting = CountingFiles::default();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &counting, test_cost::policy()).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let (_, _, key_file) = real_keys();
    files.create(&mut profile_lock, &key_file, None).unwrap();
    for stray in [0x01, 0x10] {
        std::fs::write(locator_path(&database, stray), b"left by a crash").unwrap();
    }
    let (_, _, other_profile) = real_keys();
    let token = unlocked_kind_of(&other_profile);
    assert_eq!(token.id(), key_file.factor_kind(), "same kind");

    assert_eq!(
        files.remove_other_locators(&mut profile_lock, token),
        Err(StoreError::UnlockTokenMismatch)
    );
    assert_eq!(counting.removals.get(), 0, "nothing removed");
    assert!(locator_path(&database, 0x01).exists());
    assert!(locator_path(&database, 0x10).exists());
}

/// Card PS-841 (review SL-PS841): a token taken before a re-wrap of the same
/// key file (here a password change, stored with `replace_root_key`) names
/// neither the new wrap nor anything else on disk, so it removes nothing.
#[test]
fn a_token_from_before_a_re_wrap_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let counting = CountingFiles::default();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &counting, test_cost::policy()).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let (_, _, key_file) = real_keys();
    files.create(&mut profile_lock, &key_file, None).unwrap();
    for stray in [0x01, 0x10] {
        std::fs::write(locator_path(&database, stray), b"left by a crash").unwrap();
    }
    let token = unlocked_kind_of(&key_file);
    let old = Password::for_unlock("store test password").unwrap();
    let new = Password::for_set("a new store password").unwrap();
    let rewrapped = {
        with_environment(|environment| {
            change_password(&key_file.root_key, &old, &new, environment).unwrap()
        })
    };
    files
        .replace_root_key(&mut profile_lock, &rewrapped)
        .unwrap();

    assert_eq!(
        files.remove_other_locators(&mut profile_lock, token),
        Err(StoreError::UnlockTokenMismatch)
    );
    assert_eq!(counting.removals.get(), 0, "nothing removed");
    assert!(locator_path(&database, 0x01).exists());
    assert!(locator_path(&database, 0x10).exists());
}

/// SL-PS842H holder (a)+(b), card PS-862: a token that names the stored key
/// file of `two.db` (a real unlock of it), passed with the lock of `one.db`,
/// removes nothing. The refusal comes before the key file is read: not one
/// file operation happens, and the stray locators of `two.db` stay.
#[test]
fn a_locator_removal_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let one = directory.path().join("one.db");
    let two = directory.path().join("two.db");
    let (_, _, key_file) = real_keys();
    let mut lock_of_two = ProfileLock::acquire(&two).unwrap();
    KeyFiles::with_kdf_cost(&two, &PlatformFiles, test_cost::policy())
        .unwrap()
        .create(&mut lock_of_two, &key_file, None)
        .unwrap();
    drop(lock_of_two);
    for stray in [0x01, 0x10] {
        std::fs::write(locator_path(&two, stray), b"left by a crash").unwrap();
    }
    let token = unlocked_kind_of(&key_file);
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    let counting = CountingFiles::default();
    let counted_files_of_two =
        KeyFiles::with_kdf_cost(&two, &counting, test_cost::policy()).unwrap();

    assert_eq!(
        counted_files_of_two.remove_other_locators(&mut lock_of_one, token),
        Err(StoreError::LockOfAnotherDatabase)
    );
    assert_eq!(counting.operations.get(), 0, "no read, write or remove");
    assert!(locator_path(&two, 0x01).exists());
    assert!(locator_path(&two, 0x10).exists());
}

// ---- PS-843 (SL-HOLD-PS843-r2 4/6 D1 to D14): a stray T1 locator is listed first ----

/// The origin byte `0x02` of a superseded name.
const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;

/// The name of a T1 item: the payload of a locator of kind `0x10`.
fn t1_name(byte: u8) -> Vec<u8> {
    vec![byte; 160]
}

/// Writes a canonical locator of kind `0x10` naming `name` (version 1, kind byte),
/// as a crash in a kind change or a creation leaves it.
fn plant_t1_locator(database: &Path, name: &[u8]) {
    let mut bytes = vec![1, 0x10];
    bytes.extend_from_slice(name);
    std::fs::write(locator_path(database, 0x10), bytes).unwrap();
}

/// `<db>.t1-attempts`.
fn list_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".t1-attempts");
    PathBuf::from(name)
}

/// The `(origin, name)` entries of a list, in order.
type Entries = Vec<(AttemptOrigin, Vec<u8>)>;

/// The `(origin, name)` entries of the list of `database`; empty when there is
/// no list.
fn listed(database: &Path) -> Entries {
    let Ok(bytes) = std::fs::read(list_path(database)) else {
        return Vec::new();
    };
    AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
        .collect()
}

/// The canonical bytes of a list of `(origin, name)` entries (layout v1 of ADR
/// 0008 section 2.10), to plant one.
fn list_bytes(entries: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = vec![1, u8::try_from(entries.len()).unwrap()];
    for (origin, name) in entries {
        bytes.push(*origin);
        bytes.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(name);
    }
    bytes
}

/// A T2 profile (real Argon2id) at `profile.db` in a new directory, with the token
/// of a real unlock of its key file.
struct T2Profile {
    _directory: tempfile::TempDir,
    database: PathBuf,
    key_file: KeyFile,
    token: UnlockedKind,
}

impl T2Profile {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let (_, _, key_file) = real_keys();
        let mut lock = ProfileLock::acquire(&database).unwrap();
        KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy())
            .unwrap()
            .create(&mut lock, &key_file, None)
            .unwrap();
        let token = unlocked_kind_of(&key_file);
        Self {
            _directory: directory,
            database,
            key_file,
            token,
        }
    }

    /// `remove_other_locators` through `files`, with the token of the real unlock.
    fn remove_strays(&self, files: &dyn FileSystem) -> Result<(), StoreError> {
        let mut lock = ProfileLock::acquire(&self.database).unwrap();
        KeyFiles::with_kdf_cost(&self.database, files, test_cost::policy())
            .unwrap()
            .remove_other_locators(&mut lock, self.token)
    }
}

/// The real file system that watches the T1 stray path (card PS-843): at the
/// record of a superseded name it notes whether the locator of kind `0x10` is still
/// there, at the removal of that locator the entries listed then; it can fail the
/// record (`Io`) or the removal of one locator kind.
struct Watching {
    database: PathBuf,
    record_fails: bool,
    removal_fails_for: Option<u8>,
    locator_there_at_record: RefCell<Vec<bool>>,
    listed_at_t1_removal: RefCell<Vec<Entries>>,
}

impl Watching {
    fn new(database: &Path) -> Self {
        Self {
            database: database.to_path_buf(),
            record_fails: false,
            removal_fails_for: None,
            locator_there_at_record: RefCell::new(Vec::new()),
            listed_at_t1_removal: RefCell::new(Vec::new()),
        }
    }
}

impl FileSystem for Watching {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::Locator(0x10)) {
            self.listed_at_t1_removal
                .borrow_mut()
                .push(listed(&self.database));
        }
        if let Some(kind) = self.removal_fails_for
            && target.role() == TargetRole::Sibling(SiblingFile::Locator(kind))
        {
            return Err(io::Error::other("read-only file system"));
        }
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<pigeon_platform::key_files::RecordedAttempt<'lock>, RecordAttemptError> {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        self.locator_there_at_record
            .borrow_mut()
            .push(locator_path(&self.database, 0x10).exists());
        if self.record_fails {
            return Err(RecordAttemptError::Io(io::ErrorKind::Other));
        }
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// D1, mutant n2: a canonical stray of a T2 profile is listed with origin `0x02`,
/// its payload exactly, and then its file goes.
#[test]
fn a_stray_t1_locator_is_listed_as_superseded_and_then_its_file_goes() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));

    profile.remove_strays(&PlatformFiles).unwrap();

    assert_eq!(listed(&profile.database), [(SUPERSEDED, t1_name(1))]);
    assert!(!locator_path(&profile.database, 0x10).exists());
}

/// D2, mutant n1: the locator of kind `0x10` is still there when its name is
/// recorded, and the list holds the name when that locator is removed.
#[test]
fn the_name_is_listed_while_the_stray_locator_is_still_there() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    let watching = Watching::new(&profile.database);

    profile.remove_strays(&watching).unwrap();

    assert_eq!(*watching.locator_there_at_record.borrow(), [true]);
    assert_eq!(
        *watching.listed_at_t1_removal.borrow(),
        [vec![(SUPERSEDED, t1_name(1))]]
    );
}

/// D3, mutant n1: a name that cannot be listed (the record fails, the list is
/// full, the list is malformed) keeps its locator byte-identical and the list
/// byte-equal, and the error is that of the listing.
#[test]
fn a_stray_whose_name_cannot_be_listed_keeps_its_locator() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    let locator_before = std::fs::read(locator_path(&profile.database, 0x10)).unwrap();
    let failing = Watching {
        record_fails: true,
        ..Watching::new(&profile.database)
    };
    assert_eq!(
        profile.remove_strays(&failing),
        Err(StoreError::Io(io::ErrorKind::Other))
    );
    assert!(!list_path(&profile.database).exists());
    assert!(failing.listed_at_t1_removal.borrow().is_empty());

    let full = list_bytes(&(10..18).map(|byte| (1, t1_name(byte))).collect::<Vec<_>>());
    let malformed = [1, 2, 1, 0, 1, b'a', 1, 0, 1, b'a'].to_vec();
    for (list, expected) in [
        (full, StoreError::AttemptListFull),
        (malformed, StoreError::AttemptListMalformed),
    ] {
        std::fs::write(list_path(&profile.database), &list).unwrap();

        assert_eq!(profile.remove_strays(&PlatformFiles), Err(expected));

        assert_eq!(
            std::fs::read(locator_path(&profile.database, 0x10)).unwrap(),
            locator_before
        );
        assert_eq!(std::fs::read(list_path(&profile.database)).unwrap(), list);
    }
}

/// D4, mutant n25: a stray T1 locator that cannot be listed does not stop the
/// removal of the hardware strays.
#[test]
fn a_stray_that_cannot_be_listed_still_lets_the_other_strays_go() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    for kind in [0x01, 0x04] {
        std::fs::write(locator_path(&profile.database, kind), b"left by a crash").unwrap();
    }
    let failing = Watching {
        record_fails: true,
        ..Watching::new(&profile.database)
    };

    assert!(profile.remove_strays(&failing).is_err());

    assert!(!locator_path(&profile.database, 0x01).exists());
    assert!(!locator_path(&profile.database, 0x04).exists());
    assert!(locator_path(&profile.database, 0x10).exists());
}

/// D5, mutant n25: a hardware stray that cannot be removed still lets the T1 name
/// be listed and its file go, and the other hardware strays go too; the failure is
/// returned after the last.
#[test]
fn a_failed_hardware_locator_removal_still_lists_the_t1_name() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    for kind in [0x01, 0x02, 0x04] {
        std::fs::write(locator_path(&profile.database, kind), b"left by a crash").unwrap();
    }
    let failing = Watching {
        removal_fails_for: Some(0x01),
        ..Watching::new(&profile.database)
    };

    assert!(matches!(
        profile.remove_strays(&failing),
        Err(StoreError::Io(_))
    ));

    assert_eq!(listed(&profile.database), [(SUPERSEDED, t1_name(1))]);
    assert!(!locator_path(&profile.database, 0x10).exists());
    assert!(locator_path(&profile.database, 0x01).exists());
    assert!(!locator_path(&profile.database, 0x02).exists());
    assert!(!locator_path(&profile.database, 0x04).exists());
}

/// D6, mutant n6: a stray already listed with `0x02` is not written again and its
/// file goes; one listed with `0x01` (a set-up whose drop failed) becomes `0x02`
/// in the same place.
#[test]
fn a_stray_already_listed_is_not_written_again_and_its_file_goes() {
    let profile = T2Profile::new();
    let before = list_bytes(&[(1, t1_name(7)), (2, t1_name(1))]);
    std::fs::write(list_path(&profile.database), &before).unwrap();
    plant_t1_locator(&profile.database, &t1_name(1));

    profile.remove_strays(&PlatformFiles).unwrap();

    assert_eq!(std::fs::read(list_path(&profile.database)).unwrap(), before);
    assert!(!locator_path(&profile.database, 0x10).exists());

    let attempt_first = list_bytes(&[(1, t1_name(1)), (1, t1_name(7))]);
    std::fs::write(list_path(&profile.database), attempt_first).unwrap();
    plant_t1_locator(&profile.database, &t1_name(1));

    profile.remove_strays(&PlatformFiles).unwrap();

    assert_eq!(
        listed(&profile.database),
        [
            (SUPERSEDED, t1_name(1)),
            (AttemptOrigin::Attempt, t1_name(7))
        ]
    );
    assert!(!locator_path(&profile.database, 0x10).exists());
}

/// A T1 store kept in memory for the tests (card PS-843): it stands in for the
/// OS credential store, not for cryptography. `pigeon-crypto` makes the T1
/// value, the root key and the wrap; this only stores the value under the
/// recorded name, hands it back, and counts every removal with its name.
struct MemoryKeychain {
    name: Vec<u8>,
    item: Mutex<Option<zeroize::Zeroizing<[u8; T1Value::LEN]>>>,
    removed: Mutex<Vec<Vec<u8>>>,
}

impl MemoryKeychain {
    fn new(name: Vec<u8>) -> Self {
        Self {
            name,
            item: Mutex::new(None),
            removed: Mutex::new(Vec::new()),
        }
    }

    fn removed(&self) -> Vec<Vec<u8>> {
        self.removed.lock().unwrap().clone()
    }
}

impl OpenedForTests for MemoryKeychain {}

impl FactorSource for MemoryKeychain {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Ok(PreparedLocator::for_tests(KeyLocator::new(
            self.name.clone(),
        )))
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        let NewKey::Stored { attempt, value } = key else {
            panic!("a T1 store is given a recorded attempt and the value");
        };
        assert_eq!(attempt.locator().bytes(), self.name, "the recorded name");
        *self.item.lock().unwrap() = Some(zeroize::Zeroizing::new(*value.bytes()));
        Ok(Created::Stored(attempt))
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.removed.lock().unwrap().push(locator.bytes().to_vec());
        if locator.bytes() == self.name {
            self.item.lock().unwrap().take();
        }
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        assert!(matches!(input, HardwareInput::Stored), "T1 has no input");
        assert_eq!(locator.bytes(), self.name, "the locator names the item");
        let item = self.item.lock().unwrap();
        let value = item
            .as_ref()
            .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))?;
        out.buffer_mut().copy_from_slice(&value[..]);
        Ok(T1Value::LEN)
    }
}

/// The seed of the T1 profile of D7 (a canonical provisioning payload).
const T1_SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

/// D7, mutant n3: a live T1 profile, made through the attempt chain (record, the
/// real set-up of `pigeon-crypto`, `create_t1`) and unlocked for real, keeps its
/// locator of kind `0x10` byte-identical, lists nothing, and asks the store
/// nothing; the stray hardware locator goes.
#[test]
fn a_live_t1_profile_keeps_its_locator_and_lists_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy()).unwrap();
    let keychain = MemoryKeychain::new(t1_name(3));
    let password = Password::for_set("store test password").unwrap();
    let seed = Seed::from_provisioning(T1_SEED).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let wrapped = {
        let attempt = files
            .record_attempt(&mut lock, keychain.prepare_locator().unwrap())
            .unwrap();
        let (root_key, wrapped, attempt) = with_environment(|environment| {
            create_with_os_keychain(
                &password,
                &keychain,
                attempt,
                &seed,
                &SystemClock,
                environment,
            )
            .unwrap()
        });
        let (_, database_key) = create_database_key(&root_key).unwrap();
        let key_file = KeyFile {
            root_key: wrapped.clone(),
            database_key,
        };
        files.create_t1(attempt, &key_file).unwrap();
        wrapped
    };
    assert!(
        !list_path(&database).exists(),
        "the set-up dropped its entry"
    );
    let token = {
        let name = KeyLocator::new(t1_name(3));
        let unlocked = with_environment(|environment| {
            unlock_with_factor(
                &wrapped,
                Some(&Password::for_unlock("store test password").unwrap()),
                FactorAccess::new(&keychain, &name),
                RamPolicy::Checked,
                environment,
            )
            .unwrap()
        });
        unlocked.kind()
    };
    assert_eq!(token.id(), 0x10);
    let live_locator = std::fs::read(locator_path(&database, 0x10)).unwrap();
    std::fs::write(locator_path(&database, 0x01), b"left by a crash").unwrap();

    files.remove_other_locators(&mut lock, token).unwrap();

    assert_eq!(
        std::fs::read(locator_path(&database, 0x10)).unwrap(),
        live_locator
    );
    assert!(!locator_path(&database, 0x01).exists());
    assert!(!list_path(&database).exists(), "nothing listed");
    assert!(keychain.removed().is_empty(), "the store is asked nothing");
}

/// D8, mutant n4: an unusable stray of kind `0x10` is not listed and stays byte
/// for byte, with exactly `LocatorUnusable`.
#[test]
fn an_unusable_stray_t1_locator_is_not_listed_and_stays() {
    let profile = T2Profile::new();
    let mut too_long = vec![1, 0x10];
    too_long.resize(4097, 7);
    let unusable: [Vec<u8>; 8] = [
        b"left by a crash".to_vec(),
        Vec::new(),
        vec![1],
        vec![1, 0x10],
        [vec![0, 0x10], t1_name(1)].concat(),
        [vec![2, 0x10], t1_name(1)].concat(),
        [vec![1, 0x01], t1_name(1)].concat(),
        too_long,
    ];
    for bytes in unusable {
        std::fs::write(locator_path(&profile.database, 0x10), &bytes).unwrap();

        assert_eq!(
            profile.remove_strays(&PlatformFiles),
            Err(StoreError::LocatorUnusable),
            "{:?}",
            &bytes[..bytes.len().min(4)]
        );

        assert_eq!(
            std::fs::read(locator_path(&profile.database, 0x10)).unwrap(),
            bytes
        );
        assert!(!list_path(&profile.database).exists(), "nothing listed");
    }
}

/// D9: a stray of 4095 and of 4096 bytes is listed whole, its payload exactly.
#[test]
fn a_stray_t1_locator_at_the_size_cap_is_listed_whole() {
    let profile = T2Profile::new();
    for (file_len, byte) in [(4095_usize, 5_u8), (4096, 6)] {
        let name = vec![byte; file_len - 2];
        plant_t1_locator(&profile.database, &name);

        profile.remove_strays(&PlatformFiles).unwrap();

        assert_eq!(listed(&profile.database).last(), Some(&(SUPERSEDED, name)));
        assert!(!locator_path(&profile.database, 0x10).exists());
    }
}

/// D10, mutant n24: a token from before a re-wrap lists nothing.
#[test]
fn a_stale_token_lists_nothing() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    let locator_before = std::fs::read(locator_path(&profile.database, 0x10)).unwrap();
    let old = Password::for_unlock("store test password").unwrap();
    let new = Password::for_set("a new store password").unwrap();
    let rewrapped = {
        with_environment(|environment| {
            change_password(&profile.key_file.root_key, &old, &new, environment).unwrap()
        })
    };
    let mut lock = ProfileLock::acquire(&profile.database).unwrap();
    KeyFiles::with_kdf_cost(&profile.database, &PlatformFiles, test_cost::policy())
        .unwrap()
        .replace_root_key(&mut lock, &rewrapped)
        .unwrap();
    drop(lock);

    assert_eq!(
        profile.remove_strays(&PlatformFiles),
        Err(StoreError::UnlockTokenMismatch)
    );

    assert!(!list_path(&profile.database).exists());
    assert_eq!(
        std::fs::read(locator_path(&profile.database, 0x10)).unwrap(),
        locator_before
    );
}

/// D11, mutant n24: a token of another kind (a real unlock of a T2 key file, for a
/// `macos-se` profile) lists nothing.
#[test]
fn a_token_of_another_kind_lists_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy()).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    files
        .create(
            &mut lock,
            &hardware_key_file(),
            Some(&Locator::new(0x01, vec![0x01; 284]).unwrap()),
        )
        .unwrap();
    plant_t1_locator(&database, &t1_name(1));
    let locator_before = std::fs::read(locator_path(&database, 0x10)).unwrap();
    let (_, _, other_profile) = real_keys();

    assert_eq!(
        files.remove_other_locators(&mut lock, unlocked_kind_of(&other_profile)),
        Err(StoreError::UnlockTokenMismatch)
    );

    assert!(!list_path(&database).exists());
    assert_eq!(
        std::fs::read(locator_path(&database, 0x10)).unwrap(),
        locator_before
    );
}

/// D12: the lock of another database lists nothing and does no file operation.
#[test]
fn a_lock_of_another_database_lists_nothing() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    let locator_before = std::fs::read(locator_path(&profile.database, 0x10)).unwrap();
    let other = profile.database.with_file_name("other.db");
    let mut lock_of_other = ProfileLock::acquire(&other).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::with_kdf_cost(&profile.database, &counting, test_cost::policy())
            .unwrap()
            .remove_other_locators(&mut lock_of_other, profile.token),
        Err(StoreError::LockOfAnotherDatabase)
    );

    assert_eq!(counting.operations.get(), 0);
    assert!(!list_path(&profile.database).exists());
    assert_eq!(
        std::fs::read(locator_path(&profile.database, 0x10)).unwrap(),
        locator_before
    );
}

/// D13, the counting-source test of criterion 2: the listed stray is removed by
/// the next clean-up, the source asked once with the exact name, and the
/// `Deleted` answer retires the entry, so the list goes.
#[test]
fn the_listed_stray_is_removed_by_the_next_clean_up() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    profile.remove_strays(&PlatformFiles).unwrap();
    let keychain = MemoryKeychain::new(t1_name(9));

    let mut lock = ProfileLock::acquire(&profile.database).unwrap();
    let report = KeyFiles::with_kdf_cost(&profile.database, &PlatformFiles, test_cost::policy())
        .unwrap()
        .clean_up_attempts(&mut lock, &keychain)
        .unwrap();

    assert_eq!(keychain.removed(), [t1_name(1)]);
    assert_eq!(report.retired, 1);
    assert!(!list_path(&profile.database).exists());
}

/// D14: a profile whose stray name is listed and not yet removed is not removed
/// (`KeyStoreNotReady`, card PS-967), so the name keeps its record.
#[test]
fn a_profile_with_a_listed_stray_is_not_removed() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    profile.remove_strays(&PlatformFiles).unwrap();

    let mut lock = ProfileLock::acquire(&profile.database).unwrap();
    assert_eq!(
        KeyFiles::with_kdf_cost(&profile.database, &PlatformFiles, test_cost::policy())
            .unwrap()
            .remove_profile(&mut lock, &MemoryKeychain::new(t1_name(1))),
        Err(StoreError::KeyStoreNotReady)
    );

    assert_eq!(listed(&profile.database), [(SUPERSEDED, t1_name(1))]);
    assert!(key_file_exists(&profile.database));
}

fn key_file_exists(database: &Path) -> bool {
    let mut name = database.as_os_str().to_owned();
    name.push(".rootkey");
    PathBuf::from(name).exists()
}
