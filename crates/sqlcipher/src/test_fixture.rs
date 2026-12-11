// SPDX-License-Identifier: AGPL-3.0-only
//! The fixture of the unit tests of the backend: a real database key of the
//! password chain (`create_password_only` at the test cost of ADR 0002
//! section 2.3, then `create_database_key`), a database file connected with
//! it, a copy of that file with one failed page, and the listing of a test
//! directory. No double of cryptography; the one double is the memory probe,
//! a port of `pigeon-platform`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::database_key::{DatabaseKey, create_database_key};
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

use crate::backend::{SqlCipherBackend, Tables};
use crate::test_hooks::PAGE_SIZE;

/// The file name of the database in each test directory.
pub(crate) const DATABASE_FILE: &str = "profile.db";

/// Unknown memory: no advisory check and never a raise of the cost.
struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A real database key from the password `password_text`, at the test cost,
/// on a monotonic clock that advances 1 ms at every read.
pub(crate) fn real_key(password_text: &str) -> DatabaseKey {
    let password = Password::for_set(password_text).expect("password");
    let (memory, gate) = (UnknownMemory, UpgradeGate::new());
    let clock = ManualMonotonicClock::stepping(Duration::from_millis(1));
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: test_cost::policy(),
    };
    let (root_key, _wrapped) = create_password_only(&password, &environment).expect("root key");
    create_database_key(&root_key).expect("database key").0
}

/// A database file of a new profile in a temporary directory, keyed with a
/// real key, and that key.
pub(crate) struct Profile {
    pub(crate) directory: tempfile::TempDir,
    pub(crate) path: PathBuf,
    pub(crate) key: DatabaseKey,
}

impl Profile {
    /// Makes the empty file (the backend creates no file) and connects to it
    /// with [`Tables::Create`]; the connection is closed again.
    pub(crate) fn new(password_text: &str) -> Self {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join(DATABASE_FILE);
        pigeon_test_support::files::write(&path, []).expect("the empty file");
        let key = real_key(password_text);
        drop(SqlCipherBackend::connect(&path, &key, Tables::Create).expect("create"));
        Self {
            directory,
            path,
            key,
        }
    }

    /// A new connection to the file, with its tables required.
    pub(crate) fn connect(&self) -> SqlCipherBackend {
        SqlCipherBackend::connect(&self.path, &self.key, Tables::Require).expect("connect")
    }
}

/// A copy of the database at `path` beside it, with one byte of the root page
/// of `records` flipped: the page fails its HMAC at its first read. A connect
/// reads page 1 only, so it still succeeds on the copy.
pub(crate) fn failed_copy(path: &Path, key: &DatabaseKey) -> PathBuf {
    let backend = SqlCipherBackend::connect(path, key, Tables::Require).expect("connect");
    let root: i64 = backend
        .below_the_check()
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'records'",
            [],
            |row| row.get(0),
        )
        .expect("root page");
    drop(backend);
    let page = usize::try_from(root).expect("page number");
    assert!(page > 1, "the root of records is not page 1");
    let mut bytes = std::fs::read(path).expect("read the file");
    bytes[(page - 1) * PAGE_SIZE + PAGE_SIZE / 2] ^= 0x01;
    let failed = path.with_file_name("failed.db");
    pigeon_test_support::files::write(&failed, &bytes).expect("write the failed copy");
    failed
}

/// The names of the entries of `directory`, sorted.
pub(crate) fn entries(directory: &Path) -> BTreeSet<String> {
    std::fs::read_dir(directory)
        .expect("read the test directory")
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .into_string()
                .expect("a UTF-8 name")
        })
        .collect()
}
