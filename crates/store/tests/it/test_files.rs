// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the integration tests of this crate open a `SQLite` file with
//! no key: the `rusqlite` openers are banned by the lint configuration of the
//! crate outside its one opener (spec section 3.15.7). A test reads a database as
//! a plain `SQLite` client would, or builds a control database outside the store,
//! through this function. The file mutators and the process start that a test
//! needs come from `pigeon_test_support::files`. The `#[expect]` here is also the
//! negative control of its entry: an entry that stops firing leaves the
//! expectation unfulfilled, which fails the lint run.
//!
//! The function returns what the call returns, so a test keeps its own `unwrap`
//! or assertion on the result. The row of the site is in
//! `tools/guards/keylint/suppression-sites.txt`.

use std::path::Path;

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
