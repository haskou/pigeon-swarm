// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the device state tests share: the real profile database, the fixed clock and the stored record reader.

use crate::shared;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, open_database_key,
};
use pigeon_store::database::Database;
use std::path::{Path, PathBuf};

pub(crate) const RECORD_NAME: &str = "device.state.v1";

/// A real root key, its wrapped database key and the database key itself.
pub(crate) fn real_keys() -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    shared::real_keys("device state test password")
}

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

pub(crate) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

pub(crate) fn stored_record(database: &Database) -> Vec<u8> {
    database.get(RECORD_NAME).unwrap().unwrap().to_vec()
}
