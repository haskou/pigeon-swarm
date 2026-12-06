// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK call the `std::fs` mutators and
//! `Database::create`, which `crates/sdk/clippy.toml` bans: a test plants or removes a file of its
//! temporary profile through these functions, so the number of reviewed
//! `#[expect]` sites is one per form and the product has none. Each `#[expect]`
//! here is also the negative control of its entry: an entry that stops firing
//! leaves the expectation unfulfilled, which fails the lint run.
//!
//! The functions return what the call returns, so a test keeps its own
//! `unwrap` or assertion on the result. The rows of the sites are in
//! `tools/guards/keylint/suppression-sites.txt`.

use std::{
    io,
    path::{Path, PathBuf},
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
        reason = "reviewed test site: a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::write(path, contents);
    result
}

/// Writes `contents` at `path` as [`write`], then sets the file owner-only
/// through the store, as the platform keeps a file of a profile (the attempt
/// list): a planted file that is wide on its own would be reported at the
/// unlock, which is not what the test is about.
///
/// # Errors
/// The error of the write or of the restriction.
pub(crate) fn write_owner_only(
    path: impl AsRef<Path>,
    contents: impl AsRef<[u8]>,
) -> io::Result<()> {
    use pigeon_store::key_files::{FileSystem as _, PlatformFiles};
    write(&path, contents)?;
    PlatformFiles.restrict_to_owner(path.as_ref())
}

/// Removes the file at `path`, as `std::fs::remove_file`.
///
/// # Errors
/// The error of the call.
pub(crate) fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test plants a file of its temporary profile"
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
        reason = "reviewed test site: a unit test plants a file of its temporary profile"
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
        reason = "reviewed test site: a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::create_dir(path);
    result
}

/// Removes the empty directory `path`, as `std::fs::remove_dir`.
///
/// # Errors
/// The error of the call.
pub(crate) fn remove_dir(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::remove_dir(path);
    result
}

/// Copies the file `from` to `to`, as `std::fs::copy`.
///
/// # Errors
/// The error of the call.
pub(crate) fn copy(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<u64> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test plants a file of its temporary profile"
    )]
    let result = std::fs::copy(from, to);
    result
}

/// Creates the database file of a test at `path`, outside any profile lock: the
/// database of a unit test of one store table, which no profile reopens.
///
/// # Errors
/// As `Database::create`.
pub(crate) fn create_database(path: &Path, key: &DatabaseKey) -> Result<Database, StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test of a store table needs a bare database"
    )]
    let database = Database::create(path, key);
    database
}

/// Makes `link` a symbolic link to `target` with the system's `ln -s`, so this
/// crate carries no platform cfg (spec section 2.2); `false` where the system
/// has no `ln`.
pub(crate) fn link_directory(target: &str, link: &Path) -> bool {
    match std::process::Command::new("ln")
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
