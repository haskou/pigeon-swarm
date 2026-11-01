// SPDX-License-Identifier: AGPL-3.0-only
//! Real keys and real `SQLCipher` files for the mailbox record tests (PS-500):
//! the root key comes from `create_password_only` (Argon2id at 256 MiB), the
//! mailbox keys from `MailboxKey::generate` and `MailboxWriteKey::generate`,
//! the seals are AES-256-GCM. No doubles.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use crate::kdf_slots::exclusive_memory_lock;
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
use pigeon_crypto::write_grant::{ReceivedWriteGrant, WriteGrant};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox::MailboxId;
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
    MailboxKey::generate(root_key, &FixedClock).unwrap()
}

pub fn write_key(root_key: &RootKey) -> MailboxWriteKey {
    MailboxWriteKey::generate(root_key, &FixedClock).unwrap()
}

/// The next test scalar: 32 bytes no other call of this test process gets.
/// Any 32 bytes are a key of a grant record (libsignal clamps them when it reads
/// them), and a received key has no constructor from bytes, so a test holds a
/// received key the way the product does: by reading a grant record.
fn next_scalar() -> [u8; 32] {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut scalar = [0x5a_u8; 32];
    scalar[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::SeqCst).to_be_bytes());
    scalar
}

/// A write grant as a grantee holds it, read from a hand-composed record with a
/// fresh scalar (ADR 0021 section 2.5, the layout of `pigeon_crypto::write_grant`).
pub fn received_grant(
    network: &NetworkId,
    mailbox_id: MailboxId,
    version: u64,
) -> ReceivedWriteGrant {
    let id = network.as_bytes();
    let mut record = vec![1, u8::try_from(id.len()).unwrap()];
    record.extend_from_slice(id);
    record.extend_from_slice(mailbox_id.as_bytes());
    record.extend_from_slice(&next_scalar());
    record.extend_from_slice(&version.to_be_bytes());
    WriteGrant::parse(&record).unwrap()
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
