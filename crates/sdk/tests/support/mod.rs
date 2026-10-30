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
        atomic::{AtomicU64, Ordering},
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
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_sdk::{
    Account, DatabaseVault, DeviceState, InboxOutcome, Libp2pConnector, Messenger, RegistrationId,
    SharedVault, linking::LinkingGuard,
};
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
        DatabaseVault::new(self.open_database(), root_key())
    }
}

/// The [`MailboxVault`] of a test profile: the vault of the SDK over a test
/// database and the shared test root key.
pub type TestVault = DatabaseVault<&'static RootKey>;

/// The seed of the account behind a [`LinkingHolder`]. The linking state does
/// not read the messenger's account, so any valid seed will do.
const HOLDER_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// A device that holds a linking state timed by the clocks of the test: the
/// one a [`Messenger`] over a vault that is not a profile makes for itself
/// (card PS-730). The tests of the existing device's side use it where they
/// need a linking state with a clock they move by hand; there is no other way
/// to make a state, so each holder has exactly one.
pub struct LinkingHolder {
    messenger: Messenger<Libp2pConnector>,
    _profile: TestProfile,
}

impl LinkingHolder {
    /// A holder whose state reads `clock` and times the wait on `monotonic`.
    pub fn new(clock: Arc<dyn Clock>, monotonic: Arc<dyn MonotonicClock>) -> Self {
        let profile = TestProfile::new();
        let account = Account::from_seed_bytes(HOLDER_SEED, RegistrationId::generate()).unwrap();
        let messenger = Messenger::with_monotonic_clock(
            Libp2pConnector,
            account,
            SharedVault::new(profile.vault()),
            clock,
            monotonic,
        );
        Self {
            messenger,
            _profile: profile,
        }
    }

    /// The state, for the duration of the guard.
    pub async fn lock(&self) -> LinkingGuard<'_> {
        self.messenger.linking().lock().await
    }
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
