// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` store of the conformance suite: one database file in a
//! temporary directory, a new connection per handle, and a container that
//! fails its authentication by a real page whose HMAC fails.

use std::cell::RefCell;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_platform::key_files::create_new_private;
use pigeon_sqlcipher::failed_copy_for_a_test;

use super::SqlCipherBackend;
use crate::database::conformance::Planting;
use crate::database::{RecordBackend, Tables};
use crate::error::StoreError;

/// How long a handle of the suite waits for a lock another handle holds.
const BUSY_TIMEOUT: Duration = Duration::from_millis(100);

/// One database file keyed with `key`; after [`Planting::fail_container`]
/// the handles open a copy of it whose root page of `records` fails.
pub(super) struct SqlCipherStore<'key> {
    _directory: tempfile::TempDir,
    key: &'key DatabaseKey,
    path: RefCell<PathBuf>,
}

impl<'key> SqlCipherStore<'key> {
    pub(super) fn new(key: &'key DatabaseKey) -> Self {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = RefCell::new(directory.path().join("profile.db"));
        Self {
            _directory: directory,
            key,
            path,
        }
    }
}

impl Planting for SqlCipherStore<'_> {
    fn handle(&self, tables: Tables) -> Result<Box<dyn RecordBackend>, StoreError> {
        let path = self.path.borrow().clone();
        if tables == Tables::Create {
            drop(create_new_private(&path).map_err(|_| StoreError::StorageMissingOrPresent)?);
        }
        let backend = SqlCipherBackend::connect(&path, self.key, tables)?;
        // The suite makes one handle wait for a lock another holds; a short
        // timeout keeps that wait short, the refusal is the same.
        backend
            .set_busy_timeout_for_a_test(BUSY_TIMEOUT)
            .expect("busy timeout");
        Ok(Box::new(backend))
    }

    fn fail_container(&self) {
        let failed = failed_copy(&self.path.borrow(), self.key);
        self.path.replace(failed);
    }
}

/// The copy of the database at `path` whose root page of `records` fails,
/// written as a private file.
pub(super) fn failed_copy(path: &Path, key: &DatabaseKey) -> PathBuf {
    failed_copy_for_a_test(path, key, |failed, bytes| {
        create_new_private(failed).and_then(|file| file.into_file().write_all(bytes))
    })
    .expect("the failed copy")
}
