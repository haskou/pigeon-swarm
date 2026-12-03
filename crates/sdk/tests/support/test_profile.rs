// SPDX-License-Identifier: AGPL-3.0-only
//! Real device state for the integration tests of `pigeon-sdk` and of `pigeon-libp2p-client`, which
//! includes this file by path: a root key from the real password-only unlock chain (Argon2id at the
//! test cost of ADR 0002 section 2.3), a real `SQLCipher` database file per device and a real
//! profile. No doubles.
//!
//! The two banned calls (`create_password_only`, `Database::create`) are the reviewed sites of the
//! host, which names them as `super::root_key` and `super::create_database`.

use std::path::PathBuf;

use pigeon_crypto::{
    kdf::UnlockBudget,
    local_protection::{
        PasswordRule, RootKey, UnlockEnvironment, UpgradeGate,
        database_key::{DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key},
    },
    password::Password,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_sdk::{DatabaseVault, Profile, UserAuthorization, new_device_draft::ProfileEnvironment};
use pigeon_store::database::Database;

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// The environment of every profile, recovery and identity an integration test
/// opens when its subject is not the Argon2id cost: the default environment of
/// the product entries ([`ProfileEnvironment::for_open`]) with the test cost of
/// ADR 0002 section 2.3 (amendment 2026-11-10), which only the `test-support`
/// build of `pigeon-crypto` can name. Only the cost moves; the memory reading,
/// the clocks, the T1 store and the raise attempt stay the product's. A test
/// whose assertion depends on the product cost (rule R-REAL) opens through the
/// default entries instead.
pub fn test_cost_environment() -> ProfileEnvironment {
    ProfileEnvironment::for_open().with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy())
}

/// The password of the profiles of [`confirmed_profile_for_seed`].
pub const CONFIRMATION_PASSWORD: &[u8] = b"sdk test confirmation password";

/// A real profile of the account of `seed_text` and its password
/// confirmation, made the way the product makes them: the password typed again
/// (`Profile::authorize`, Argon2id at the cost of the profile, here the test
/// cost of [`test_cost_environment`], twice). The account is the one
/// `Account::from_seed_bytes` gives, device id 1. The profile is what
/// `ExistingDevice::send` runs the removed-state refusal on (ADR 0027 section
/// 2.4); keep the folder for as long as the profile is used.
pub fn confirmed_profile_for_seed(
    seed_text: &[u8],
) -> (tempfile::TempDir, Profile, UserAuthorization) {
    const PASSWORD: &[u8] = CONFIRMATION_PASSWORD;
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_in(
        &directory.path().join("confirmation.db"),
        PASSWORD,
        seed_text,
        &test_cost_environment(),
    )
    .unwrap();
    let authorization = profile.authorize(PASSWORD).unwrap();
    (directory, profile, authorization)
}

/// The root key `create` makes from the password of the test devices, at the test cost: no key file
/// carries it, so no product reader meets its header.
pub fn root_key_by(create: impl FnOnce(&Password, &UnlockEnvironment<'_>) -> RootKey) -> RootKey {
    let password = Password::for_set("sdk test device password").unwrap();
    let (memory, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stepping(std::time::Duration::from_millis(1)),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: pigeon_crypto::kdf::cost::test_cost::policy(),
    };
    create(&password, &environment)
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
        let (database_key, wrapped_database_key) = create_database_key(super::root_key()).unwrap();
        drop(super::create_database(
            &Self::path_in(&directory),
            &database_key,
        ));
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
        let key: DatabaseKey =
            open_database_key(super::root_key(), &self.wrapped_database_key).unwrap();
        Database::open(&Self::path_in(&self.directory), &key).unwrap()
    }

    /// The mailbox keys of this profile: a vault over a real database and the
    /// real root key, with no double in the key path.
    pub fn vault(&self) -> TestVault {
        DatabaseVault::new(self.open_database(), super::root_key())
    }
}

/// The [`MailboxVault`](pigeon_sdk::MailboxVault) of a test profile: the vault of the SDK over a
/// test database and the shared test root key.
pub type TestVault = DatabaseVault<&'static RootKey>;
