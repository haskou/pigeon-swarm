// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK call the `std::fs` mutators and
//! `Database::create`, which `crates/sdk/clippy.toml` bans (card PS-868, holder
//! decision SL-HOLD-PS868 amendment A2): a test plants or removes a file of its
//! temporary profile through these functions, so the number of reviewed
//! `#[expect]` sites is one per form and the product has none. Each `#[expect]`
//! here is also the negative control of its entry: an entry that stops firing
//! leaves the expectation unfulfilled, which fails the lint run.
//!
//! The functions return what the call returns, so a test keeps its own
//! `unwrap` or assertion on the result. The rows of the sites are in
//! `tools/guards/keylint/suppression-sites.txt`.

use std::{
    fs::{File, OpenOptions},
    io,
    path::Path,
};

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::{database::Database, error::StoreError};

/// Writes `contents` at `path`, replacing the file, as `std::fs::write`.
///
/// # Errors
/// The error of the call.
pub(crate) fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::write(path, contents);
    result
}

/// Removes the file at `path`, as `std::fs::remove_file`.
///
/// # Errors
/// The error of the call.
pub(crate) fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::remove_file(path);
    result
}

/// Renames `from` to `to`, as `std::fs::rename`.
///
/// # Errors
/// The error of the call.
pub(crate) fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::rename(from, to);
    result
}

/// Creates the directory `path`, as `std::fs::create_dir`.
///
/// # Errors
/// The error of the call.
pub(crate) fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::create_dir(path);
    result
}

/// Creates the directory `path` and its parents, as `std::fs::create_dir_all`.
///
/// # Errors
/// The error of the call.
pub(crate) fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::create_dir_all(path);
    result
}

/// Removes the empty directory `path`, as `std::fs::remove_dir`.
///
/// # Errors
/// The error of the call.
pub(crate) fn remove_dir(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::remove_dir(path);
    result
}

/// Removes the directory `path` and what it holds, as `std::fs::remove_dir_all`.
///
/// # Errors
/// The error of the call.
pub(crate) fn remove_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::remove_dir_all(path);
    result
}

/// Copies the file `from` to `to`, as `std::fs::copy`.
///
/// # Errors
/// The error of the call.
pub(crate) fn copy(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<u64> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::copy(from, to);
    result
}

/// Opens `path` for writing, creating it when it is missing and keeping what it
/// holds: the advisory-lock file of a test (`kdf_slots`).
///
/// # Errors
/// The error of the open.
pub(crate) fn open_lock_file(path: impl AsRef<Path>) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): the lock file of a test slot"
    )]
    let file = options.open(path);
    file
}

/// Creates the database file of a test at `path`, outside any profile lock: the
/// database of a unit test of one store table, which no profile reopens.
///
/// # Errors
/// As `Database::create`.
pub(crate) fn create_database(path: &Path, key: &DatabaseKey) -> Result<Database, StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a unit test of a store table needs a bare database"
    )]
    let database = Database::create(path, key);
    database
}
