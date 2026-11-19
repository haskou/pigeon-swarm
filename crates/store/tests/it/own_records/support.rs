// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the own records tests share: the real profile and the record encoder.

use crate::shared;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{WrappedDatabaseKey, open_database_key};
use pigeon_store::contacts::SignedRecord;
use pigeon_store::database::Database;
use pigeon_store::own_records::{Observed, OwnRecords, load, replace};
use std::path::{Path, PathBuf};

/// The name the store keeps the record under; pinned here so a rename is a
/// visible format change.
pub(crate) const RECORD_NAME: &str = "own.records.v1";

/// A profile database on disk with its keys, so it can be reopened.
pub(crate) struct Profile {
    pub(crate) _directory: tempfile::TempDir,
    pub(crate) path: PathBuf,
    pub(crate) root_key: RootKey,
    pub(crate) wrapped: WrappedDatabaseKey,
    pub(crate) database: Database,
}

impl Profile {
    pub(crate) fn new() -> Self {
        let (root_key, database_key, wrapped) = shared::real_keys("own records test password");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let database = Database::create(&path, &database_key).unwrap();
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
        open(&self.path, &self.root_key, &self.wrapped)
    }

    /// Closes and reopens the database the way a restart does.
    pub(crate) fn restart(&mut self) {
        self.database = open(&self.path, &self.root_key, &self.wrapped);
    }
}

pub(crate) fn open(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

pub(crate) fn records(doc: (u64, &[u8]), list: (u64, &[u8])) -> OwnRecords {
    OwnRecords::new(
        SignedRecord::new(doc.0, doc.1.to_vec()).unwrap(),
        SignedRecord::new(list.0, list.1.to_vec()).unwrap(),
    )
}

pub(crate) fn assert_holds(database: &Database, doc: (u64, &[u8]), list: (u64, &[u8])) {
    let held = load(database).unwrap().expect("own records");
    assert_eq!(held.identity_doc().version(), doc.0);
    assert_eq!(held.identity_doc().bytes(), doc.1);
    assert_eq!(held.device_list().version(), list.0);
    assert_eq!(held.device_list().bytes(), list.1);
}

/// The stored value of a well-formed record, to edit.
pub(crate) fn encoded(doc: (u64, &[u8]), list: (u64, &[u8])) -> Vec<u8> {
    let profile = Profile::new();
    replace(
        &profile.database,
        None,
        &records(doc, list),
        Observed::NoBaseline,
    )
    .unwrap();
    profile.database.get(RECORD_NAME).unwrap().unwrap().to_vec()
}
