// SPDX-License-Identifier: AGPL-3.0-only
//! The test fixture of this crate, one copy for its two kinds of test: every
//! module of the `it` binary declares it (`mod shared`), and the unit tests of
//! `src/` include the same file (`test_fixture`, `src/lib.rs`), because an
//! integration test cannot depend on a `cfg(test)` module of the crate. It
//! holds the unknown-memory probe, the fixed clock and the real password chain
//! (`create_password_only` at the test cost of ADR 0002 section 2.3, then
//! `create_database_key`). No doubles of cryptography; the two doubles here are
//! a memory probe and a wall clock, which are ports and not cryptography.
//!
//! The modules keep only what differs: their password text, a `Profile` of
//! another shape and their record names.

#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    dead_code,
    reason = "the unit tests and the integration binary each use part of this fixture"
)]

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::{KdfCost, test_cost};
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, WrappedRootKey,
    create_password_only_for_tests,
};
use pigeon_crypto::mothers;
use pigeon_crypto::mothers::doubles::UnknownMemory;
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_platform::monotonic::{ManualMonotonicClock, MonotonicClock};
use pigeon_store::contacts::{ContactRecord, RevokedKey, plant_bytes_for_a_test};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};
use pigeon_store::key_files::KeyFile;
use pigeon_store_charter::StoreCharter;

/// A wall clock that always shows the same instant.
pub(crate) struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

/// Runs `run` with an unlock environment at the test cost whose monotonic
/// clock advances 1 ms at every read.
pub(crate) fn with_environment<R>(run: impl FnOnce(&UnlockEnvironment<'_>) -> R) -> R {
    with_environment_at(
        &ManualMonotonicClock::stepping(Duration::from_millis(1)),
        test_cost::policy(),
        run,
    )
}

/// Runs `run` with an unlock environment on `clock` at `cost`. A test that
/// needs a stopped clock or the production cost names it here.
pub(crate) fn with_environment_at<R>(
    clock: &dyn MonotonicClock,
    cost: KdfCost,
    run: impl FnOnce(&UnlockEnvironment<'_>) -> R,
) -> R {
    let (memory, gate) = (UnknownMemory, UpgradeGate::new());
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: cost,
    };
    run(&environment)
}

/// A real root key, its wrapped database key and the database key itself, from
/// the password `password_text` at the test cost.
pub(crate) fn real_keys(password_text: &str) -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    let (root_key, _wrapped_root) = real_password_only_root(password_text, test_cost::policy());
    let (database_key, wrapped) = create_database_key(&root_key).unwrap();
    (root_key, database_key, wrapped)
}

/// A new profile database `profile.db` in `directory`, and its path.
pub(crate) fn new_database(
    directory: &tempfile::TempDir,
    key: &DatabaseKey,
) -> (PathBuf, Database) {
    let path = directory.path().join("profile.db");
    let database = Database::create(&path, key).unwrap();
    (path, database)
}

/// Closes and reopens the database the way a restart does: the database key is
/// opened again from its wrap under the root key.
pub(crate) fn reopen(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

/// A profile database on disk with its keys, so it can be reopened: the
/// record suites (contacts, own records, transactions, batch sequences) share
/// it. Its password is a fixture value that no assertion reads.
pub(crate) struct Profile {
    pub(crate) _directory: tempfile::TempDir,
    pub(crate) path: PathBuf,
    pub(crate) root_key: RootKey,
    pub(crate) wrapped: WrappedDatabaseKey,
    pub(crate) database: Database,
}

impl Profile {
    /// A new profile database from real keys at the test cost.
    pub(crate) fn new() -> Self {
        let (root_key, database_key, wrapped) = real_keys("record suites test password");
        let directory = tempfile::tempdir().unwrap();
        let (path, database) = new_database(&directory, &database_key);
        Self {
            _directory: directory,
            path,
            root_key,
            wrapped,
            database,
        }
    }

    /// A second handle on the same file, as another process has it.
    pub(crate) fn second_handle(&self) -> Database {
        reopen(&self.path, &self.root_key, &self.wrapped)
    }

    /// Closes and reopens the database the way a restart does.
    pub(crate) fn restart(&mut self) {
        self.database = self.second_handle();
    }
}

/// A real password-only root key and its key file (both wraps) from the
/// password `password_text` at `cost`, with the database key the file wraps.
pub(crate) fn real_key_file(password_text: &str, cost: KdfCost) -> (RootKey, DatabaseKey, KeyFile) {
    let (root_key, wrapped_root) = real_password_only_root(password_text, cost);
    let (database_key, wrapped_database) = create_database_key(&root_key).unwrap();
    let key_file = KeyFile {
        root_key: wrapped_root,
        database_key: wrapped_database,
    };
    (root_key, database_key, key_file)
}

fn real_password_only_root(password_text: &str, cost: KdfCost) -> (RootKey, WrappedRootKey) {
    let password = Password::for_set(password_text).unwrap();
    with_environment_at(
        &ManualMonotonicClock::stepping(Duration::from_millis(1)),
        cost,
        |environment| create_password_only_for_tests(&password, environment).unwrap(),
    )
}

/// Device `id` holding `key` in the account of `seed`, as a contact reads it
/// from a verified `DeviceList`: the one builder of a device in the tests.
pub(crate) fn remote_device(seed: &[u8], id: u8, key: DeviceAuthPublicKey) -> RemoteDevice {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let device_id = DeviceId::new(id).unwrap();
    let mut devices = DeviceSet::new();
    devices.add(device_id, key).unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let list = signer.device_list_for_tests(1, &devices).unwrap();
    VerifiedDeviceList::verify(&list, signer.keys(), None)
        .unwrap()
        .active_device(device_id)
        .unwrap()
}

/// The account of the contacts of the tests that need no account of their own: test account A.
pub(crate) fn account_a() -> AccountId {
    *mothers::account_keys_a()
        .expect("account keys")
        .account_id()
}

/// `pairs` in the stored order: ascending by key.
fn ascending(mut pairs: Vec<RevokedKey>) -> Vec<RevokedKey> {
    pairs.sort_by_key(|(_, key)| key.serialize());
    pairs
}

/// The revoked set, the reload guard and the checkpoint a record holds.
#[derive(Default)]
pub(crate) struct Holding {
    revoked: Vec<RevokedKey>,
    guard: Option<(Vec<RevokedKey>, Vec<RevokedKey>)>,
    checkpoint: (u64, u32),
    added_at: Vec<(DeviceAuthPublicKey, u64)>,
}

impl Holding {
    /// What `record` holds now, to change a part of it: the keys it holds keep their `added_at`.
    pub(crate) fn of(record: &ContactRecord) -> Self {
        let state = record.reload_state();
        let checkpoint = state.checkpoint();
        let guard = state.guard();
        let held = record.revoked_keys().iter().chain(
            guard
                .iter()
                .flat_map(|pairs| pairs.allowed().iter().chain(pairs.pinned())),
        );
        Self {
            revoked: record.revoked_keys().to_vec(),
            guard: guard.map(|pairs| (pairs.allowed().to_vec(), pairs.pinned().to_vec())),
            checkpoint: (checkpoint.floor(), checkpoint.compacted_count()),
            added_at: held
                .filter_map(|(_, key)| checkpoint.added_at(key).map(|at| (*key, at)))
                .collect(),
        }
    }

    /// A state that holds `revoked` and nothing else.
    pub(crate) fn revoking(revoked: Vec<RevokedKey>) -> Self {
        Self::default().revoked(revoked)
    }

    /// With `revoked` as the revoked set.
    pub(crate) fn revoked(mut self, revoked: Vec<RevokedKey>) -> Self {
        self.revoked = revoked;
        self
    }

    /// With the reload guard `(allowed, pinned)`.
    pub(crate) fn guard(mut self, allowed: Vec<RevokedKey>, pinned: Vec<RevokedKey>) -> Self {
        self.guard = Some((allowed, pinned));
        self
    }

    /// With the checkpoint `(floor, count)` and `added_at` for the keys it names; any other held
    /// key gets 1.
    pub(crate) fn checkpoint(
        mut self,
        floor: u64,
        count: u32,
        added_at: Vec<(DeviceAuthPublicKey, u64)>,
    ) -> Self {
        self.checkpoint = (floor, count);
        self.added_at = added_at;
        self
    }

    /// The state of `account_id` the rows of this holding make, or the refusal of the reader.
    pub(crate) fn state(self, account_id: &AccountId) -> Result<StoredReloadState, StoreError> {
        let revoked = ascending(self.revoked);
        let guard = self
            .guard
            .map(|(allowed, pinned)| (ascending(allowed), ascending(pinned)));
        let held = revoked.iter().chain(
            guard
                .iter()
                .flat_map(|(allowed, pinned)| allowed.iter().chain(pinned)),
        );
        let added_at = held
            .map(|(_, key)| {
                let at = self
                    .added_at
                    .iter()
                    .find(|(named, _)| named == key)
                    .map_or(1, |(_, at)| *at);
                (*key, at)
            })
            .collect();
        StoredReloadState::from_store(
            account_id,
            revoked,
            guard,
            self.checkpoint.0,
            self.checkpoint.1,
            added_at,
            &StoreCharter::mint(),
        )
        .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))
    }

    /// `record` holding this state.
    ///
    /// # Errors
    ///
    /// `ContactMalformed` for a state the rows could not hold.
    pub(crate) fn on(self, record: ContactRecord) -> Result<ContactRecord, StoreError> {
        let state = self.state(record.reload_state().account_id())?;
        record.with_reload_state(state)
    }
}

/// Stores `bytes` under the contact row `name` through the test-support planter for bytes (the
/// generic writers of `Database` refuse the namespace).
pub(crate) fn plant_contact_row(database: &Database, name: &str, bytes: &[u8]) {
    plant_bytes_for_a_test(database, name, bytes).unwrap();
}
