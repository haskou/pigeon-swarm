// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK create a database, which
//! `crates/sdk/clippy.toml` bans as `Database::create` (the tests use
//! `Database::create_for_tests` of `pigeon-store`, feature `test-support`), and
//! two small helpers of the SDK tests (a link and a sibling path). The file
//! mutators a test needs come from `pigeon_test_support::files`.
//!
//! The functions return what the call returns, so a test keeps its own
//! `unwrap` or assertion on the result.

use std::{
    io,
    path::{Path, PathBuf},
};

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::{database::Database, error::StoreError};
use pigeon_test_support::files;

/// Creates the database file of a test at `path`, outside any profile lock: the
/// database of a unit test of one store table, which no profile reopens.
///
/// # Errors
/// As `Database::create`.
pub(crate) fn create_database(path: &Path, key: &DatabaseKey) -> Result<Database, StoreError> {
    Database::create_for_tests(path, key)
}

/// Makes `link` a symbolic link to `target` with the system's `ln -s`, so this
/// crate carries no platform cfg (spec section 2.2); `false` where the system
/// has no `ln`.
pub(crate) fn link_directory(target: &str, link: &Path) -> bool {
    match files::command("ln")
        .arg("-s")
        .arg(target)
        .arg(link)
        .status()
    {
        Ok(status) => {
            assert!(status.success(), "ln -s failed: {status}");
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => panic!("ln -s could not run: {error}"),
    }
}

/// The file beside the database at `path` that `suffix` names.
pub(crate) fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}
