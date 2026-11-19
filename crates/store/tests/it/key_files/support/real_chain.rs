// SPDX-License-Identifier: AGPL-3.0-only
//! The real password chain: Argon2id at the test cost and a real key file written to disk.

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::{KdfCost, test_cost};
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_store::key_files::KeyFile;
use std::sync::OnceLock;
use std::time::Duration;

/// Unknown memory: no advisory check and never a raise.
pub(crate) struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A real password-only root key and key file (Argon2id under `cost`,
/// AES-256-GCM). No doubles.
pub(crate) fn real_key_file_at(cost: KdfCost) -> (RootKey, KeyFile) {
    let password = Password::for_set(PASSWORD_OF_THE_REAL_CHAIN).unwrap();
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
        kdf_cost: cost,
    };
    let (root_key, wrapped_root) = create_password_only(&password, &environment).unwrap();
    let (_database_key, wrapped) = create_database_key(&root_key).unwrap();
    let key_file = KeyFile {
        root_key: wrapped_root,
        database_key: wrapped,
    };
    (root_key, key_file)
}

pub(crate) const PASSWORD_OF_THE_REAL_CHAIN: &str = "store staging test password";

/// A root key and the wrapped database key it seals, from the real chain at the
/// test cost (ADR 0002 section 2.3, amendment 2026-11-10). No doubles.
pub(crate) fn real_keys() -> (RootKey, WrappedDatabaseKey) {
    let (root_key, key_file) = real_key_file_at(test_cost::policy());
    (root_key, key_file.database_key)
}

/// A database key of the real chain; the derivation runs once per process.
pub(crate) fn database_key() -> DatabaseKey {
    static KEYS: OnceLock<(RootKey, WrappedDatabaseKey)> = OnceLock::new();
    let (root_key, wrapped) = KEYS.get_or_init(real_keys);
    open_database_key(root_key, wrapped).unwrap()
}
