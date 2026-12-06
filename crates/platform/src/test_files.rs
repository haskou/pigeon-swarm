// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of this crate call a file mutator or start a
//! process: every `std::fs` and `std::os::unix::fs` mutator, the raw `rustix::fs`
//! calls and `std::process::Command::new` are banned by the lint configuration of
//! the crate outside the durability barrier (`key_files::barrier`) and its named
//! sites. A test plants, changes or removes a file of its temporary directory, or
//! starts a child, through these functions, so the number of reviewed `#[expect]`
//! sites is one per form and no product site is added. Each `#[expect]` here is
//! also the negative control of its entry: an entry that stops firing leaves the
//! expectation unfulfilled, which fails the lint run.
//!
//! The functions return what the call returns, so a test keeps its own `unwrap`
//! or assertion on the result. Each one is compiled on the targets of its callers
//! only, so none is dead code on another target. The rows of the sites are in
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
        reason = "reviewed test site: a unit test plants a file of its temporary directory"
    )]
    let result = std::fs::write(path, contents);
    result
}

/// Creates the directory `path`, as `std::fs::create_dir`.
///
/// # Errors
/// The error of the call.
pub(crate) fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test plants a directory in its temporary directory"
    )]
    let result = std::fs::create_dir(path);
    result
}

/// Creates the directory `path` and its missing parents, as
/// `std::fs::create_dir_all`.
///
/// # Errors
/// The error of the call.
pub(crate) fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test plants a directory tree in its temporary directory"
    )]
    let result = std::fs::create_dir_all(path);
    result
}

/// Removes the file at `path`, as `std::fs::remove_file`.
///
/// # Errors
/// The error of the call.
pub(crate) fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test removes a file of its temporary directory"
    )]
    let result = std::fs::remove_file(path);
    result
}

/// Removes the directory `path` and everything in it, as
/// `std::fs::remove_dir_all`. Unix only, as its callers.
///
/// # Errors
/// The error of the call.
#[cfg(unix)]
pub(crate) fn remove_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test removes a directory tree of its temporary directory"
    )]
    let result = std::fs::remove_dir_all(path);
    result
}

/// Copies the file `from` to `to`, as `std::fs::copy`: a snapshot of a file that
/// is not a profile file (the backing database of a test keyring daemon). Linux
/// only, as its callers, the daemon tests of the Secret Service adapter.
///
/// # Errors
/// The error of the call.
#[cfg(target_os = "linux")]
pub(crate) fn copy(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<u64> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a daemon test snapshots the database of its test keyring, not a profile file"
    )]
    let result = std::fs::copy(from, to);
    result
}

/// Sets the permissions of `path`, as `std::fs::set_permissions`. Unix only, as
/// its callers.
///
/// # Errors
/// The error of the call.
#[cfg(unix)]
pub(crate) fn set_permissions(
    path: impl AsRef<Path>,
    permissions: std::fs::Permissions,
) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test plants a mode on an entry of its temporary directory"
    )]
    let result = std::fs::set_permissions(path, permissions);
    result
}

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

/// Opens `path` with `options`, as `std::fs::OpenOptions::open`. Unix only, as
/// its callers: the terminal tests open the far end of a pseudo-terminal, and
/// the lock tests open with the options of the sidecar.
///
/// # Errors
/// The error of the call.
#[cfg(unix)]
pub(crate) fn open_with(
    options: &std::fs::OpenOptions,
    path: impl AsRef<Path>,
) -> io::Result<std::fs::File> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a terminal test opens the far end of its pseudo-terminal"
    )]
    let result = options.open(path);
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

/// A command that runs `program`, as `std::process::Command::new`: a test runs
/// its own binary again in a child, or starts a test helper (a bus daemon, a
/// control script).
pub(crate) fn command(program: impl AsRef<OsStr>) -> Command {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed test site: a unit test starts its own binary or a test helper as a child"
    )]
    let result = Command::new(program);
    result
}
