// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the integration tests of this crate call a file mutator, open
//! a `SQLite` file or start a process: the `std::fs` mutators, the `rusqlite`
//! openers and `std::process::Command::new` are banned by the lint
//! configuration of the crate outside its one opener (spec section 3.15.7). A
//! test plants, changes or removes a file of its temporary directory, opens a
//! plain `SQLite` connection or starts a test helper through these functions,
//! so the number of reviewed `#[expect]` sites is one per form and no product
//! site is added. Each `#[expect]` here is also the negative control of its
//! entry: an entry that stops firing leaves the expectation unfulfilled, which
//! fails the lint run.
//!
//! The functions return what the call returns, so a test keeps its own
//! `unwrap` or assertion on the result. The rows of the sites are in
//! `tools/guards/keylint/suppression-sites.txt`.

use std::ffi::OsStr;
use std::process::Command;
use std::{io, path::Path};

/// Writes `contents` at `path`, replacing the file, as `std::fs::write`.
///
/// # Errors
/// The error of the call.
pub(crate) fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a test plants a file of its temporary directory"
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
        reason = "reviewed test site: a test removes a file of its temporary directory"
    )]
    let result = std::fs::remove_file(path);
    result
}

/// Creates the directory `path`, as `std::fs::create_dir`.
///
/// # Errors
/// The error of the call.
pub(crate) fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a test plants a directory in its temporary directory"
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
        reason = "reviewed test site: a test removes a directory of its temporary directory"
    )]
    let result = std::fs::remove_dir(path);
    result
}

/// Opens the `SQLite` file at `path` with no key, as
/// `rusqlite::Connection::open`: a test reads a database as a plain `SQLite`
/// client would, or builds a control database outside the store.
///
/// # Errors
/// The error of the call.
pub(crate) fn open_sqlite(path: impl AsRef<Path>) -> rusqlite::Result<rusqlite::Connection> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a test opens a file of its temporary directory as a plain SQLite client"
    )]
    let result = rusqlite::Connection::open(path);
    result
}

/// A command that runs `program`, as `std::process::Command::new`: a test
/// starts a system tool (`openssl` as an independent oracle, `ln` to plant a
/// symbolic link).
pub(crate) fn command(program: impl AsRef<OsStr>) -> Command {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a test starts a system tool as a child"
    )]
    let result = Command::new(program);
    result
}
