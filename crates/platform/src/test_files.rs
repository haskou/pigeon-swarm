// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of this crate call a `std::fs` mutator that the
//! lint configuration of the crate bans outside the durability barrier
//! (`key_files::barrier`): a test plants a file of its temporary directory through
//! these functions, so the number of reviewed `#[expect]` sites is one per form
//! and no product site is added. Each `#[expect]` here is also the negative
//! control of its entry: an entry that stops firing leaves the expectation
//! unfulfilled, which fails the lint run.
//!
//! The functions return what the call returns, so a test keeps its own `unwrap`
//! or assertion on the result. The rows of the sites are in
//! `tools/guards/keylint/suppression-sites.txt`.

use std::{io, path::Path};

/// Creates `to` as a second name of the file `from`, as `std::fs::hard_link`.
///
/// # Errors
/// The error of the call.
pub(crate) fn hard_link(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test plants a second name of a file of its temporary directory"
    )]
    let result = std::fs::hard_link(from, to);
    result
}

/// Renames `from` onto `to`, as `std::fs::rename`: an atomic swap of a file that
/// is not a profile file (the backing database of a test keyring daemon), so no
/// durability barrier is wanted. Linux only, as its one caller, the daemon tests
/// of the Secret Service adapter.
///
/// # Errors
/// The error of the call.
#[cfg(target_os = "linux")]
pub(crate) fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a daemon test swaps the database of its test keyring, not a profile file"
    )]
    let result = std::fs::rename(from, to);
    result
}
