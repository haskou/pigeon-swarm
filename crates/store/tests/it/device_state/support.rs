// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the device state tests share: the real profile database, the fixed clock and the stored record reader.

use crate::shared;
pub(crate) use crate::shared::{new_database, reopen};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{DatabaseKey, WrappedDatabaseKey};
use pigeon_store::database::Database;

pub(crate) const RECORD_NAME: &str = "device.state.v1";

/// A real root key, its wrapped database key and the database key itself.
pub(crate) fn real_keys() -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    shared::real_keys("device state test password")
}

pub(crate) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

pub(crate) fn stored_record(database: &Database) -> Vec<u8> {
    database.get(RECORD_NAME).unwrap().unwrap().to_vec()
}
