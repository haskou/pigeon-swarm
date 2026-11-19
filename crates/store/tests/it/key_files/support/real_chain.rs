// SPDX-License-Identifier: AGPL-3.0-only
//! The real password chain: Argon2id at the test cost and a real key file written to disk.

use crate::shared;
use pigeon_crypto::kdf::cost::{KdfCost, test_cost};
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, open_database_key,
};
use pigeon_store::key_files::KeyFile;
use std::sync::OnceLock;

/// A real password-only root key and key file (Argon2id under `cost`,
/// AES-256-GCM). No doubles.
pub(crate) fn real_key_file_at(cost: KdfCost) -> (RootKey, KeyFile) {
    let (root_key, _database_key, key_file) =
        shared::real_key_file(PASSWORD_OF_THE_REAL_CHAIN, cost);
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
