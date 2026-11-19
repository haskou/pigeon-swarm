// SPDX-License-Identifier: AGPL-3.0-only
//! The real keys of the database tests: the chain from `create_password_only` to `create_database_key`, and the locator path.

use crate::shared;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::key_files::KeyFile;
use std::path::{Path, PathBuf};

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

/// A root key and a database key from the real chain.
pub(crate) fn real_keys() -> (RootKey, DatabaseKey, KeyFile) {
    shared::real_key_file("store test password", test_cost::policy())
}
