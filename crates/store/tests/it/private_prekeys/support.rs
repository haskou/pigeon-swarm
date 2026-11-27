// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the private prekeys tests share: the real profile database, the fixed clock and the prekey sets.

use crate::shared::{self, FixedClock};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, open_database_key,
};
use pigeon_crypto::prekey_batch::generate_one_time_prekeys;
use pigeon_crypto::prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_store::database::Database;
use std::path::{Path, PathBuf};

pub(crate) const RECORD_NAME: &str = "prekeys.private.v1";

/// A real root key, its wrapped database key and the database key itself.
pub(crate) fn real_keys() -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    shared::real_keys("private prekeys test password")
}

pub(crate) fn new_database(
    directory: &tempfile::TempDir,
    key: &DatabaseKey,
) -> (PathBuf, Database) {
    let path = directory.path().join("profile.db");
    let database = Database::create(&path, key).unwrap();
    (path, database)
}

/// Closes and reopens the database the way a restart does.
pub(crate) fn reopen(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

pub(crate) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

pub(crate) fn registration(id: u32) -> RegistrationId {
    RegistrationId::new(id).unwrap()
}

/// The identity key the prekeys of these tests are signed with.
pub(crate) fn identity() -> IdentityPrivateKey {
    Seed::from_provisioning(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01")
        .unwrap()
        .identity()
        .unwrap()
}

/// Real signed, Kyber and `one_time` one-time prekeys for the given pair of ids.
pub(crate) fn prekeys(device_id: u8, registration_id: u32, one_time: usize) -> PrivatePrekeys {
    let (_, mut private) = generate_static_prekeys_with_registration_id(
        &identity(),
        device(device_id),
        registration(registration_id),
        &FixedClock,
    )
    .unwrap();
    let (_, secrets) = generate_one_time_prekeys(one_time, &|_| false).unwrap();
    private.add_one_time_prekeys(secrets).unwrap();
    private
}

pub(crate) fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
}
