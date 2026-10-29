// SPDX-License-Identifier: AGPL-3.0-only
//! Real device state for the `sdk` tests: a root key from the real
//! password-only unlock chain (Argon2id at its production cost), a real
//! `SQLCipher` database file per device and `DeviceState::load_or_create` on
//! it. No doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

pub mod fake_network;
pub mod node_process;

use std::{
    fs::{File, OpenOptions},
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::clock::Clock;
use pigeon_crypto::{
    kdf::UnlockBudget,
    local_protection::{
        MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, UpgradeGate,
        create_password_only,
        database_key::{DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key},
    },
    password::Password,
};
use pigeon_platform::clock::SystemClock;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    DeviceState, InboxOutcome, MailboxVault,
    linking::ExistingDevice,
    mailbox_vault::{
        create_mailbox, load_mailbox, mark_registered, registered_version, rotate_mailbox,
    },
};
use pigeon_store::{database::Database, error::StoreError, own_mailboxes::OwnMailbox};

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

/// The profile root key, derived once per test process: every test device
/// has its own database, but they share one unlock.
pub fn root_key() -> &'static RootKey {
    static ROOT_KEY: OnceLock<RootKey> = OnceLock::new();
    ROOT_KEY.get_or_init(|| {
        let _lock = exclusive_memory_lock();
        let password = Password::for_set("sdk test device password").unwrap();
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
        create_password_only(&password, &environment).unwrap().0
    })
}

/// One device's profile on disk: its database file and the means to reopen it.
pub struct TestProfile {
    directory: tempfile::TempDir,
    wrapped_database_key: WrappedDatabaseKey,
}

impl TestProfile {
    /// Creates a new profile with an empty database.
    pub fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let (database_key, wrapped_database_key) = create_database_key(root_key()).unwrap();
        Database::create(&Self::path_in(&directory), &database_key).unwrap();
        Self {
            directory,
            wrapped_database_key,
        }
    }

    /// Where the database of this profile is (it is gone when the profile is
    /// dropped).
    pub fn database_path(&self) -> PathBuf {
        Self::path_in(&self.directory)
    }

    fn path_in(directory: &tempfile::TempDir) -> PathBuf {
        directory.path().join("profile.db")
    }

    /// Opens the database again, the way a restart does.
    pub fn open_database(&self) -> Database {
        let key: DatabaseKey = open_database_key(root_key(), &self.wrapped_database_key).unwrap();
        Database::open(&Self::path_in(&self.directory), &key).unwrap()
    }

    /// The device state of this profile: created on first use, loaded after.
    pub fn device_state(&self) -> DeviceState {
        DeviceState::load_or_create(&self.open_database(), root_key()).unwrap()
    }

    /// The mailbox keys of this profile: a vault over a real database and the
    /// real root key, with no double in the key path.
    pub fn vault(&self) -> TestVault {
        TestVault {
            database: self.open_database(),
            remembers: Arc::new(AtomicBool::new(true)),
        }
    }
}

/// The [`MailboxVault`] of a test profile: the functions the product profile
/// uses, over the test database and root key.
pub struct TestVault {
    database: Database,
    /// Whether the record of an accepted registration is written; a test turns
    /// it off to play the crash between the node's answer and that record.
    remembers: Arc<AtomicBool>,
}

impl TestVault {
    /// The switch of the record of accepted registrations; it stays usable
    /// after the vault was handed to a messenger.
    pub fn registration_record_switch(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.remembers)
    }
}

impl MailboxVault for TestVault {
    fn load(&self, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        load_mailbox(&self.database, root_key(), network)
    }

    fn create(&self, network: &NetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        create_mailbox(&self.database, root_key(), network, clock)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        rotate_mailbox(&self.database, root_key(), mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError> {
        registered_version(&self.database, mailbox, node_address)
    }

    fn mark_registered(&self, mailbox: &OwnMailbox, node_address: &str) -> Result<(), StoreError> {
        if !self.remembers.load(Ordering::SeqCst) {
            return Ok(());
        }
        mark_registered(&self.database, mailbox, node_address)
    }
}

/// The linking state of a device that links nothing: no linking is pending, so
/// the receiver never finds a blob that is the linking handler's.
pub fn no_linking() -> ExistingDevice {
    ExistingDevice::with_platform_clock(Arc::new(SystemClock))
}

/// The plaintext of an outcome that must be a message.
pub fn message(outcome: InboxOutcome) -> zeroize::Zeroizing<Vec<u8>> {
    match outcome {
        InboxOutcome::Message(plaintext) => plaintext,
        InboxOutcome::Linking(_) => {
            panic!("the linking handler took a blob, no linking is pending")
        }
    }
}
