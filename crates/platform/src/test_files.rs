// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of this crate call a file operation that
//! only this crate may name: `std::os::unix::fs::symlink` and the raw
//! `rustix::fs::open` are banned by the lint configuration of the crate outside
//! the durability barrier (`key_files::barrier`) and its named sites, and a crate
//! other than this one carries no platform `cfg`. The other file mutators and the
//! process start that a test needs come from `pigeon_test_support::files`. Each
//! `#[expect]` here is also the negative control of its entry: an entry that
//! stops firing leaves the expectation unfulfilled, which fails the lint run.
//!
//! The functions return what the call returns, so a test keeps its own `unwrap`
//! or assertion on the result. Each one is compiled on the targets of its callers
//! only, so none is dead code on another target. The rows of the sites are in
//! `tools/guards/keylint/suppression-sites.txt`.

#[cfg(unix)]
use std::{io, path::Path};

/// Creates `link` as a symbolic link to `original`, as
/// `std::os::unix::fs::symlink`.
///
/// # Errors
/// The error of the call.
#[cfg(unix)]
pub(crate) fn symlink(original: impl AsRef<Path>, link: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test plants a link in its temporary directory"
    )]
    let result = std::os::unix::fs::symlink(original, link);
    result
}

/// Opens `path` with `flags` and `mode`, as `rustix::fs::open`. Linux only, as
/// its one caller: the data-directory tests open a directory the way the node
/// does.
///
/// # Errors
/// The error of the call.
#[cfg(target_os = "linux")]
pub(crate) fn rustix_open(
    path: &Path,
    flags: rustix::fs::OFlags,
    mode: rustix::fs::Mode,
) -> rustix::io::Result<std::os::fd::OwnedFd> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a data-directory test opens its directory as the node does"
    )]
    let result = rustix::fs::open(path, flags, mode);
    result
}
