// SPDX-License-Identifier: AGPL-3.0-only
//! The file calls that the unit tests of `pigeon-platform` make and that only
//! this crate may name: a symbolic link planted in a temporary directory and the
//! raw `rustix::fs::open` of a directory. Both are banned in `pigeon-platform`
//! (the durability barrier and its named sites are in this crate), and no other
//! crate carries a platform `cfg`.
//!
//! The functions return what the call returns, so a test keeps its own `unwrap`
//! or assertion on the result. They exist under the feature `test-support` (and
//! in this crate's own tests) only; a dev-dependency of `pigeon-platform` turns
//! the feature on, so no product build contains them.

#[cfg(unix)]
use std::path::Path;

/// Creates `link` as a symbolic link to `original`, as
/// `std::os::unix::fs::symlink`.
///
/// # Errors
/// The error of the call.
#[cfg(unix)]
pub fn symlink(original: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
    std::os::unix::fs::symlink(original, link)
}

/// Opens `path` with `flags` and `mode`, as `rustix::fs::open`. Linux only, as
/// its one caller: the data-directory tests open a directory the way the node
/// does.
///
/// # Errors
/// The error of the call.
#[cfg(target_os = "linux")]
pub fn rustix_open(
    path: &Path,
    flags: rustix::fs::OFlags,
    mode: rustix::fs::Mode,
) -> rustix::io::Result<std::os::fd::OwnedFd> {
    rustix::fs::open(path, flags, mode)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn symlink_makes_a_link_that_reads_back_its_original() {
        let directory = tempfile::tempdir().unwrap();
        let link = directory.path().join("link");
        symlink("original", &link).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("original"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rustix_open_opens_a_directory_and_refuses_a_missing_path() {
        use rustix::fs::{Mode, OFlags, fstat};
        let directory = tempfile::tempdir().unwrap();
        let descriptor = rustix_open(
            directory.path(),
            OFlags::DIRECTORY | OFlags::RDONLY,
            Mode::empty(),
        )
        .unwrap();
        assert_eq!(fstat(&descriptor).unwrap().st_mode & 0o170_000, 0o040_000);
        let missing = directory.path().join("missing");
        assert_eq!(
            rustix_open(&missing, OFlags::RDONLY, Mode::empty()).unwrap_err(),
            rustix::io::Errno::NOENT
        );
    }
}
