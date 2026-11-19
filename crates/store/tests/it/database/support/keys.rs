// SPDX-License-Identifier: AGPL-3.0-only
//! The real keys of the database tests: the chain from `create_password_only` to `create_database_key`, and the locator path.

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::database_key::{DatabaseKey, create_database_key};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_store::key_files::KeyFile;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `<db>.locator-<kk>`, derived here from the database path by the names of
/// ADR 0008 section 2.10: the store hands out the path of no key file (PS-862,
/// PS-865), so no other module can rewrite or remove one by its raw path. The
/// test directories hold no symlink, so the path as spelled is the canonical
/// one the store names the files after.
pub(crate) fn locator_path(database: &Path, kind: u8) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(format!(".locator-{kind:02x}"));
    PathBuf::from(name)
}

/// `SQLCipher` 4 defaults (asserted from the decrypted header below).
pub(crate) const PAGE_SIZE: usize = 4096;
pub(crate) const RESERVE: usize = 80;
pub(crate) const SALT_LEN: usize = 16;
pub(crate) const IV_LEN: usize = 16;
pub(crate) const MARKER: &[u8] = b"PS021-SECRET-MARKER-0f1e2d3c4b5a69788796a5b4c3d2e1f0";

/// Unknown memory: no advisory check and never a raise.
pub(crate) struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

pub(crate) fn with_environment<R>(run: impl FnOnce(&UnlockEnvironment<'_>) -> R) -> R {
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
pub(crate) fn real_keys() -> (RootKey, DatabaseKey, KeyFile) {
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
