// SPDX-License-Identifier: AGPL-3.0-only
//! The answers of the owner-only checks, the owner-only restrictions and the
//! durability barrier on every target that is not unix.
//!
//! Off unix nothing in this crate can prove or make a file owner-only, nor sync
//! a directory, yet. Each item here therefore answers
//! [`io::ErrorKind::Unsupported`] without any call to the file system: never
//! `true`, never success, so no caller can take an unprotected key file for a
//! protected one (fail closed), and no commit of the barrier (module `barrier`
//! on unix) moves, links or removes a file it cannot make durable. A target's
//! own implementation replaces each item when it lands, one owner per item.
//!
//! The module is compiled on those targets and natively under `cfg(test)`, so
//! the answers are tested on the Linux test host.
//!
//! The two `test-support` helpers at the end, `permission_bits_of` and
//! `widen`, are test support only (compiled with that feature on a target that
//! is not unix, never in a product build, and natively under `cfg(test)` so
//! their answers are tested too; the module gate `any(test, not(unix))` and
//! the item gate `any(test, feature = "test-support")` together give that
//! set): they answer fail-open so the mode tests of other crates read one
//! answer on every platform, and no product decision reads them.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::path::Path;

/// The text of every refusal here: no path, no secret.
const UNSUPPORTED: &str = "owner-only files are not supported on this platform yet";

/// The one refusal every item answers.
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED)
}

/// The exclusive, owner-only create of a key file: nothing is created.
pub(super) fn create_exclusive(_path: &Path) -> io::Result<File> {
    Err(unsupported())
}

/// The sync of the directory that holds `path`: not done, so no rename or
/// link is reported durable.
pub(super) fn sync_directory(_path: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// The replace commit of the barrier: it would end in [`sync_directory`], which
/// is not done, so nothing is renamed and the answer is that of the sync.
pub(super) fn replace(_temporary: &Path, path: &Path) -> io::Result<()> {
    sync_directory(path)
}

/// The exclusive-create commit of the barrier: nothing is linked, for the reason
/// of [`replace`].
pub(super) fn link(_temporary: &Path, path: &Path) -> io::Result<()> {
    sync_directory(path)
}

/// The removal commit of the barrier: nothing is removed, for the reason of
/// [`replace`].
pub(super) fn remove_durably(path: &Path) -> io::Result<()> {
    sync_directory(path)
}

/// The removal of an unused temporary file: not done, because no temporary is
/// ever created here ([`create_exclusive`]); a file at the name is not ours.
pub(super) fn remove_temporary(_temporary: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// Whether the file of `metadata` is owner-only: no answer, never `true`.
pub(super) fn metadata_is_owner_only(_metadata: &Metadata) -> io::Result<bool> {
    Err(unsupported())
}

/// The restriction of the file at `path` to its owner: not done.
pub(super) fn restrict(_path: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// The owner-only restriction of the profile lock sidecar that `options` will
/// create: refused before any open, and `ProfileLock::acquire` propagates it.
pub(crate) fn restrict_sidecar(_options: &mut OpenOptions) -> io::Result<()> {
    Err(unsupported())
}

/// Test support only: the mode every key file has on unix, so a mode test reads
/// one answer on every platform. Fail-open on purpose; no product code reads it.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn permission_bits_of(_metadata: &Metadata) -> u32 {
    super::OWNER_ONLY_MODE
}

/// Test support only: nothing to widen where the platform keeps no permission
/// bits, so `false`. No product code reads it.
#[cfg(any(test, feature = "test-support"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same fallible signature as the unix version, so callers do not branch on the platform"
)]
pub(super) fn widen(_path: &Path) -> io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests;

/// The fail-open answers of the two test-support helpers, pinned so a change
/// of either is seen: no product code reads them.
#[cfg(test)]
mod test_support_answers {
    use super::{permission_bits_of, widen};

    #[test]
    fn the_reported_mode_is_the_owner_only_mode() {
        let directory = tempfile::tempdir().expect("tempdir");
        let metadata = std::fs::metadata(directory.path()).expect("metadata");

        assert_eq!(permission_bits_of(&metadata), 0o600);
    }

    #[test]
    fn nothing_is_widened_and_the_file_keeps_its_mode() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        crate::test_files::write(&path, b"wrapped root key").expect("file");
        let before = std::fs::metadata(&path).expect("metadata").permissions();

        assert!(!widen(&path).expect("an answer"));

        assert_eq!(
            std::fs::metadata(&path).expect("metadata").permissions(),
            before
        );
    }
}

/// The off-unix commits of the barrier against real files on the test host:
/// each answers `Unsupported` and leaves every file as it was.
#[cfg(test)]
mod barrier_answers {
    use std::io::{self, Write as _};
    use std::path::{Path, PathBuf};

    use super::{link, remove_durably, remove_temporary, replace};
    use crate::key_files::create_new_private;

    fn is_unsupported(result: &io::Result<()>) -> bool {
        matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported)
    }

    /// A real file of `bytes` at `directory/name`, made by the product create
    /// (the unix body on the test host).
    fn planted(directory: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = directory.join(name);
        let mut file = create_new_private(&path).expect("a real file");
        file.write_all(bytes).expect("bytes");
        path
    }

    fn bytes_at(path: &Path) -> Vec<u8> {
        std::fs::read(path).expect("the file is still there")
    }

    #[test]
    fn off_unix_a_replace_moves_nothing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_file = planted(directory.path(), "profile.db.rootkey", b"old wrap");
        let temporary = planted(directory.path(), "profile.db.rootkey.tmp", b"new wrap");

        assert!(is_unsupported(&replace(&temporary, &key_file)));

        assert_eq!(bytes_at(&key_file), b"old wrap");
        assert_eq!(bytes_at(&temporary), b"new wrap");
    }

    #[test]
    fn off_unix_an_exclusive_create_links_nothing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let temporary = planted(directory.path(), "profile.db.rootkey.tmp-0", b"wrap");
        let key_file = directory.path().join("profile.db.rootkey");

        assert!(is_unsupported(&link(&temporary, &key_file)));

        assert!(std::fs::symlink_metadata(&key_file).is_err(), "no link");
        assert_eq!(bytes_at(&temporary), b"wrap");
    }

    #[test]
    fn off_unix_a_removal_removes_nothing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_file = planted(directory.path(), "profile.db.rootkey", b"wrap");

        assert!(is_unsupported(&remove_durably(&key_file)));

        assert_eq!(bytes_at(&key_file), b"wrap");
    }

    #[test]
    fn off_unix_a_temporary_is_never_removed() {
        let directory = tempfile::tempdir().expect("tempdir");
        let temporary = planted(directory.path(), "profile.db.rootkey.tmp", b"half");

        assert!(is_unsupported(&remove_temporary(&temporary)));

        assert_eq!(bytes_at(&temporary), b"half");
    }
}
