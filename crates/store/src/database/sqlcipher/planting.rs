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
use pigeon_sqlcipher::{PAGE_SIZE, TestValue};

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

/// A copy of the database at `path` beside it, with one byte of the root page
/// of `records` flipped: the page fails its HMAC at its first read. A connect
/// reads page 1 only, so it still succeeds on the copy.
pub(super) fn failed_copy(path: &Path, key: &DatabaseKey) -> PathBuf {
    let backend = SqlCipherBackend::connect(path, key, Tables::Require).expect("connect");
    let root = backend
        .query_for_a_test(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'records'",
            &[],
        )
        .expect("root page");
    drop(backend);
    let [row] = root.as_slice() else {
        panic!("one root page: {root:?}");
    };
    let [TestValue::Integer(root)] = row.as_slice() else {
        panic!("a page number: {row:?}");
    };
    let page = usize::try_from(*root).expect("page number");
    assert!(page > 1, "the root of records is not page 1");
    let mut bytes = std::fs::read(path).expect("read the file");
    bytes[(page - 1) * PAGE_SIZE + PAGE_SIZE / 2] ^= 0x01;
    let failed = path.with_file_name("failed.db");
    create_new_private(&failed)
        .and_then(|file| file.into_file().write_all(&bytes))
        .expect("write the failed copy");
    failed
}
