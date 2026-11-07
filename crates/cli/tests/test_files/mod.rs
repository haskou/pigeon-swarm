// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the integration tests of the command-line tool call the `std::fs`
//! mutators, which `crates/cli/clippy.toml` bans (card PS-868, holder decision
//! SL-HOLD-PS868 amendment A2): a test plants a password file, a snapshot or a
//! lock file through these functions, so the number of reviewed `#[expect]`
//! sites is one per form and the product has none. Each `#[expect]` here is
//! also the negative control of its entry: an entry that stops firing leaves the
//! expectation unfulfilled, which fails the lint run.
//!
//! The functions return what the call returns, so a test keeps its own
//! `unwrap` on the result. The rows of the sites are in
//! `tools/guards/keylint/suppression-sites.txt`.

#![allow(
    dead_code,
    reason = "each test binary declares this module and uses some of the functions"
)]

use std::{
    fs::{File, OpenOptions, Permissions},
    io,
    path::Path,
};

/// Writes `contents` at `path`, replacing the file.
///
/// # Errors
/// The error of the call.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a test plants a file in its temporary directory"
    )]
    let result = std::fs::write(path, contents);
    result
}

/// Sets the permissions of `path`.
///
/// # Errors
/// The error of the call.
pub fn set_permissions(path: impl AsRef<Path>, permissions: Permissions) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a test plants a file in its temporary directory"
    )]
    let result = std::fs::set_permissions(path, permissions);
    result
}

/// Creates the directory `path` and its parents.
///
/// # Errors
/// The error of the call.
pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a test plants a file in its temporary directory"
    )]
    let result = std::fs::create_dir_all(path);
    result
}

/// Removes the directory `path` and what it holds.
///
/// # Errors
/// The error of the call.
pub fn remove_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a test plants a file in its temporary directory"
    )]
    let result = std::fs::remove_dir_all(path);
    result
}

/// Creates or truncates the file `path` and opens it for writing.
///
/// # Errors
/// The error of the call.
pub fn create_file(path: impl AsRef<Path>) -> io::Result<File> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): a test plants a file in its temporary directory"
    )]
    let result = File::create(path);
    result
}

/// Opens `path` for writing, creating it when it is missing and keeping what it holds: the advisory-lock file of a test slot (`kdf_slots`).
///
/// # Errors
/// The error of the call.
pub fn open_lock_file(path: impl AsRef<Path>) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site (PS-868): the lock file of a test slot"
    )]
    let result = options.open(path);
    result
}
