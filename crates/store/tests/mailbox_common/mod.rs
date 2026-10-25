// SPDX-License-Identifier: AGPL-3.0-only
//! Real keys and real `SQLCipher` files for the mailbox record tests (PS-500):
//! the root key comes from `create_password_only` (Argon2id at 256 MiB), the
//! mailbox keys from `MailboxKey::generate` and `MailboxWriteKey::generate`,
//! the seals are AES-256-GCM. No doubles.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::clock::Clock;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::password::Password;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::database::Database;

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

struct CountingClock(AtomicU64);

impl MonotonicClock for CountingClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.fetch_add(1, Ordering::SeqCst))
    }
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

/// Serializes the 256 MiB Argon2 matrices across test processes (the same
/// lock file as `pigeon-crypto`'s tests, handbook "Toolchain").
fn exclusive_memory_lock() -> File {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

/// A real root key, its wrapped database key and the database key itself.
pub fn real_keys(password_text: &str) -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    let _lock = exclusive_memory_lock();
    let password = Password::for_set(password_text).unwrap();
    let (memory, clock, gate) = (
        UnknownMemory,
        CountingClock(AtomicU64::new(0)),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
    };
    let (root_key, _) = create_password_only(&password, &environment).unwrap();
    let (database_key, wrapped) = create_database_key(&root_key).unwrap();
    (root_key, database_key, wrapped)
}

/// A second, unrelated root key.
pub fn other_root_key() -> RootKey {
    real_keys("another profile's password").0
}

pub fn new_database(directory: &tempfile::TempDir, key: &DatabaseKey) -> (PathBuf, Database) {
    let path = directory.path().join("profile.db");
    let database = Database::create(&path, key).unwrap();
    (path, database)
}

/// Closes and reopens the database the way a restart does.
pub fn reopen(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

pub fn network(bytes: &[u8]) -> NetworkId {
    NetworkId::new(bytes.to_vec()).unwrap()
}

pub fn mailbox_key(root_key: &RootKey) -> MailboxKey {
    MailboxKey::generate(Some(root_key), &FixedClock).unwrap()
}

pub fn write_key(root_key: &RootKey) -> MailboxWriteKey {
    MailboxWriteKey::generate(Some(root_key), &FixedClock).unwrap()
}

/// Lower-case hex, for the record names the module docs promise.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

/// Whether `needle` appears anywhere in the bytes of the file at `path`.
pub fn file_contains(path: &Path, needle: &[u8]) -> bool {
    std::fs::read(path)
        .unwrap()
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The error of a result whose success type has no `Debug` (secrets).
pub fn error_of<T>(
    result: Result<T, pigeon_store::error::StoreError>,
) -> pigeon_store::error::StoreError {
    result.err().expect("expected an error")
}

/// `record` with the byte at `index` flipped.
pub fn flipped(record: &[u8], index: usize) -> Vec<u8> {
    let mut copy = record.to_vec();
    copy[index] ^= 0x01;
    copy
}
