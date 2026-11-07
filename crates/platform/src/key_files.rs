// SPDX-License-Identifier: AGPL-3.0-only
//! Small private files next to the database: the wrapped root key and the
//! factor locators (ADR 0008 section 2.10, card PS-021).
//!
//! They live outside `SQLCipher` because they are needed to open it. None of
//! them is a secret by itself (ADR 0008 section 2.1), but they are kept
//! owner-only and replaced atomically, so a crash never leaves a half-written
//! key file:
//!
//! 1. the new content is written to `<file>.tmp`, created exclusively
//!    (`O_CREAT | O_EXCL`) with mode **0600** on unix;
//! 2. the temporary file is `fsync`ed;
//! 3. it is renamed over `<file>` (atomic on the same file system);
//! 4. the directory is `fsync`ed (unix), so the rename itself is durable.
//!
//! On Windows the profile directory's owner-only ACL is the protection (ADR
//! 0008 section 2.10, checked by PS-095) and a directory cannot be opened for
//! `fsync`; steps 1 to 3 are the same.
//!
//! Nothing here interprets the bytes of a key file or a locator (the formats of
//! `pigeon-crypto` and `pigeon-store`); the attempt list is the one exception
//! (module `attempt_list`, ADR 0008 section 2.10). This module reads with a size
//! cap, writes atomically, removes, and reports or tightens the mode.
//!
//! **Every mutation is bound to the profile lock (card PS-865, holder decision
//! SL-HOLD865).** [`write_atomically`], [`create_new_atomically`] and
//! [`remove`] take a [`KeyFileTarget`], minted only from a `&mut`
//! [`ProfileLock`] (module `target`), and no path: overwriting a live key file with garbage
//! or removing it under another open of the profile is key loss, so no code
//! may do either without holding the lock of that very database. The reads,
//! the mode report and [`restrict_to_owner`] change no content and keep a
//! path. The forms that take a path are private to this module. A rewrite and
//! a removal also clear the temporaries of their file (module `temporaries`).
//! The rename of the staging database onto the database path takes a
//! [`StagingPromotion`], minted from the lock too, and syncs before and after
//! (module `promotion`, card PS-880).
//!
//! [`ProfileLock`]: crate::profile_lock::ProfileLock

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod attempt_list;
mod promotion;
mod read;
mod target;
mod temporaries;
mod user_file;

pub use attempt_list::{
    ATTEMPT_LIST_MAX_LEN, AttemptEntry, AttemptList, AttemptOrigin, MAX_ATTEMPTS,
    MalformedAttemptList, RecordAttemptError, RecordedAttempt, record_attempt,
    record_superseded_name, retire_attempts,
};
pub use promotion::{StagingPromotion, promote_staging};
pub use read::{ReadError, read_bounded};
#[cfg(test)]
pub(crate) use target::every_sibling_file;
pub use target::{KeyFileTarget, SiblingFile, TargetRole};
pub use user_file::write_user_file;

/// How many names of temporary files [`create_new_atomically`] tries before it
/// gives up: each failed try found a file of that name already there (a
/// concurrent caller, or a leftover of a crash).
const MAX_TEMPORARY_ATTEMPTS: u32 = 1024;

/// The next number that names a temporary file of [`create_new_atomically`] in
/// this process. Uniqueness does not rest on it: the exclusive create of the
/// temporary file does, so a name that another process or an earlier crash
/// already used is skipped.
static NEXT_TEMPORARY_NUMBER: AtomicU64 = AtomicU64::new(0);

/// Replaces the file of `target` with `bytes` atomically and durably,
/// owner-only (see the module documentation for the steps).
///
/// The temporaries an earlier crash left (`<file>.tmp`, `<file>.tmp-<n>`) of a
/// key file or a locator are removed first: the rename is the commit, and a
/// numbered one can keep the wrap this write replaces (module `temporaries`).
///
/// # Errors
///
/// Any I/O failure; the file is then unchanged.
pub fn write_atomically(target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
    write_atomically_at(&temporaries::swept_path(target)?, bytes)
}

/// Like [`write_atomically`], but fails with [`io::ErrorKind::AlreadyExists`]
/// when the file of `target` exists (see the private form below for the
/// steps and the guarantees to concurrent callers, PS-693).
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`], or any I/O failure of the write or the
/// link; the file is then absent or unchanged.
pub fn create_new_atomically(target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
    create_new_atomically_at(&target.into_path()?, bytes)
}

/// Removes the file of `target` and makes the removal durable, the temporaries
/// of a key file or a locator first (module `temporaries`). A missing file is
/// not an error (the removal is the completion of an explicit re-wrap, ADR 0008
/// section 2.10, and may be repeated after a crash).
///
/// # Errors
///
/// Any other I/O failure; after a failure on a temporary the file is kept.
pub fn remove(target: KeyFileTarget<'_>) -> io::Result<()> {
    remove_at(&temporaries::swept_path(target)?)
}

/// [`write_atomically`] on a path: private, so only a lock-bound target
/// reaches it.
fn write_atomically_at(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = write_temporary(path, bytes)?;
    fs::rename(&temporary, path)?;
    sync_directory(path)
}

/// [`create_new_atomically`] on a path, private like [`write_atomically_at`]:
/// the complete, synced temporary file is hard-linked to `path` (an
/// exclusive, atomic create) and then removed. For a file that must never be
/// overwritten by mistake, such as the key file of a new profile.
///
/// **Concurrent callers (PS-693).** Every call writes its own temporary file,
/// `<file>.tmp-<n>`, created exclusively, and removes only that file. Of
/// several callers on one path exactly one link succeeds and the file then
/// holds that caller's bytes; every other caller gets
/// [`io::ErrorKind::AlreadyExists`] and never a missing-file error, because
/// no caller touches the temporary file of another: only a rewrite or a removal
/// sweeps them, and that holds the profile lock, as the target of a create does.
///
/// Needs hard links: FAT and exFAT volumes are **not supported** for the
/// profile directory (the link fails, so creation fails cleanly and nothing
/// is overwritten). The result of the link is what counts: once it
/// succeeded, a temporary file that cannot be removed is left behind and is
/// not an error. A crash between the write and the link leaves one such
/// file; nothing reads it, and the next rewrite or removal removes it.
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`], or any I/O failure of the write or the
/// link; `path` is then absent or unchanged.
fn create_new_atomically_at(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = write_unique_temporary(path, bytes)?;
    match fs::hard_link(&temporary, path) {
        Ok(()) => {
            // Best effort: the committed file is `path`.
            let _ = fs::remove_file(&temporary);
            sync_directory(path)
        }
        Err(error) => {
            // The link failed; the temporary is ours and holds nothing
            // committed. Its own removal error must not hide the link error.
            let _ = fs::remove_file(&temporary);
            Err(error)
        }
    }
}

/// Writes `bytes` to a temporary file next to `path` whose name no other
/// caller can hold: `<file>.tmp-<n>` is created exclusively, and a name that
/// exists is skipped, never removed or reused. The file is synced; one that
/// could not be written is removed again.
fn write_unique_temporary(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let base = temporary_path(path)?;
    for _ in 0..MAX_TEMPORARY_ATTEMPTS {
        let number = NEXT_TEMPORARY_NUMBER.fetch_add(1, Ordering::Relaxed);
        let temporary = temporaries::numbered_path(&base, &number.to_string());
        match create_new_private(&temporary) {
            Ok(file) => {
                // The handle is closed inside `write_and_sync` before any
                // removal, so the removal also works where an open file
                // cannot be deleted.
                if let Err(error) = write_and_sync(file, bytes) {
                    let _ = fs::remove_file(&temporary);
                    return Err(error);
                }
                return Ok(temporary);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(
        "no free name for a temporary key file after many tries",
    ))
}

/// Writes `bytes` to `file` and syncs it; the file is closed on return.
fn write_and_sync(mut file: fs::File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

/// Steps 1 and 2: `<file>.tmp`, exclusive, owner-only, written and synced.
fn write_temporary(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let temporary = temporary_path(path)?;
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = create_new_private(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(temporary)
}

/// Creates `path` exclusively (`O_CREAT | O_EXCL`) with mode **0600** on unix
/// and returns the open file (the caller writes and syncs it). Elsewhere the
/// profile directory's ACL is the protection and the create is the same
/// without a mode (ADR 0008 section 2.10). Used for the key files and by the
/// store for the database file next to them (PS-248).
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`] when `path` exists, or any I/O failure;
/// `path` is then absent.
pub fn create_new_private(path: &Path) -> io::Result<File> {
    create_exclusive(path)
}

/// [`remove`] on a path, private like [`write_atomically_at`].
fn remove_at(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => sync_directory(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Whether only the owner may read or write `path` (mode `0o077` bits clear
/// on unix; always `true` elsewhere, where the profile ACL protects it).
///
/// # Errors
///
/// The file's metadata cannot be read.
pub fn is_owner_only(path: &Path) -> io::Result<bool> {
    fs::metadata(path).map(|metadata| metadata_is_owner_only(&metadata))
}

/// Like [`is_owner_only`], for a file that is already open: the answer is
/// about that file, not about whatever the path names a moment later (PS-408,
/// the password file of the CLI).
///
/// # Errors
///
/// The file's metadata cannot be read.
pub fn file_is_owner_only(file: &File) -> io::Result<bool> {
    file.metadata()
        .map(|metadata| metadata_is_owner_only(&metadata))
}

/// Sets `path` back to owner-only (0600 on unix; nothing elsewhere). Called
/// only after a successful unlock (ADR 0008 section 2.10).
///
/// # Errors
///
/// The permissions cannot be changed.
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    restrict(path)
}

/// The permission bits of `path` (unix); `0o600` where the platform keeps none,
/// so a caller reads one answer on every platform. Test support for the mode
/// tests of `pigeon-store` and `pigeon-sdk` (PS-248), which must not carry
/// platform cfg themselves (spec section 2.2). Compiled only with the
/// `test-support` feature, which the other crates enable under
/// `[dev-dependencies]` only (PS-613).
///
/// # Errors
///
/// The file's metadata cannot be read.
#[cfg(feature = "test-support")]
pub fn permission_bits(path: &Path) -> io::Result<u32> {
    fs::metadata(path).map(|metadata| permission_bits_of(&metadata))
}

/// Widens `path` so the group and others may read it, for the tests that check a
/// wide key file is reported and then tightened (PS-248). Returns `false` where
/// the platform keeps no permission bits: such a build has nothing to widen, and
/// the profile ACL already protects the file. Compiled only with the
/// `test-support` feature, like [`permission_bits`] (PS-613).
///
/// # Errors
///
/// The file's permissions cannot be read or changed.
#[cfg(feature = "test-support")]
pub fn widen_permission_bits(path: &Path) -> io::Result<bool> {
    widen(path)
}

/// `<file>.tmp` next to `path`; a path without a file name (`..`, `/`) is
/// refused instead of writing a file called `.tmp` (code review CR-PS021).
fn temporary_path(path: &Path) -> io::Result<PathBuf> {
    let Some(file_name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a key file path needs a file name",
        ));
    };
    let mut name = file_name.to_os_string();
    name.push(".tmp");
    Ok(path.with_file_name(name))
}

/// The mode of every key file (ADR 0008 sections 2.1 and 2.10). Other
/// platforms keep no mode; only the `test-support` report of a mode reads it.
#[cfg(any(unix, feature = "test-support"))]
const OWNER_ONLY_MODE: u32 = 0o600;
/// The mode the PS-248 tests widen a key file to: readable by the group and by
/// others.
#[cfg(all(unix, feature = "test-support"))]
const WIDENED_MODE: u32 = 0o644;
/// The permission bits of the group and of others.
#[cfg(unix)]
const GROUP_AND_OTHER_BITS: u32 = 0o077;
/// No permission bit.
#[cfg(unix)]
const NO_BITS: u32 = 0;
/// Every permission bit of a file (unix), so a reported mode names the bits the
/// owner, the group and others have.
#[cfg(all(unix, feature = "test-support"))]
const ALL_PERMISSION_BITS: u32 = 0o777;

#[cfg(unix)]
fn create_exclusive(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(OWNER_ONLY_MODE)
        .open(path)
}

#[cfg(not(unix))]
fn create_exclusive(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(temporaries::directory_of(path))?.sync_all()
}

#[cfg(not(unix))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same fallible signature as the unix version, so callers do not branch on the platform"
)]
fn sync_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn metadata_is_owner_only(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & GROUP_AND_OTHER_BITS == NO_BITS
}

#[cfg(not(unix))]
fn metadata_is_owner_only(_metadata: &fs::Metadata) -> bool {
    true
}

#[cfg(all(unix, feature = "test-support"))]
fn permission_bits_of(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & ALL_PERMISSION_BITS
}

#[cfg(all(not(unix), feature = "test-support"))]
fn permission_bits_of(_metadata: &fs::Metadata) -> u32 {
    OWNER_ONLY_MODE
}

#[cfg(all(unix, feature = "test-support"))]
fn widen(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(WIDENED_MODE))?;
    Ok(true)
}

#[cfg(all(not(unix), feature = "test-support"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same fallible signature as the unix version, so callers do not branch on the platform"
)]
fn widen(_path: &Path) -> io::Result<bool> {
    Ok(false)
}

#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY_MODE))
}

#[cfg(not(unix))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same fallible signature as the unix version, so callers do not branch on the platform"
)]
fn restrict(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod create_race_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile_lock::ProfileLock;

    #[test]
    fn a_written_file_reads_back_and_leaves_no_temporary() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"first").expect("write");
        write_atomically_at(&path, b"second").expect("replace");
        assert_eq!(read_bounded(&path, 4096).expect("read"), b"second");
        assert!(!temporary_path(&path).expect("named").exists());
    }

    /// Card PS-979 (mutant m2 of PS-967): the rename is durable only once its
    /// directory is synced, so a directory that cannot be opened for the sync
    /// fails the write. Mode 0o300 lets the temporary be created and renamed
    /// but refuses the read-only open of the directory. Root opens a directory
    /// of any mode, so the test asserts it is not running as root instead of
    /// skipping: it can never pass without proving the sync.
    #[cfg(unix)]
    #[test]
    fn a_write_whose_directory_cannot_be_synced_fails() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.t1-attempts");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o300)).expect("chmod");
        let mode_binds = fs::read_dir(directory.path()).is_err();
        let written = write_atomically_at(&path, b"list");
        // Restored before any assertion, so the temporary directory is removed.
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod back");

        assert!(
            mode_binds,
            "run as a user the directory mode binds, not root"
        );
        assert_eq!(
            written
                .expect_err("the sync cannot open the directory")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_new_key_file_is_created_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.locator-01");
        write_atomically_at(&path, b"locator").expect("write");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(is_owner_only(&path).expect("mode"));
    }

    #[cfg(unix)]
    #[test]
    fn a_widened_mode_is_reported_and_tightened() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"x").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(!is_owner_only(&path).expect("mode"));
        restrict_to_owner(&path).expect("restrict");
        assert!(is_owner_only(&path).expect("mode"));
    }

    #[cfg(unix)]
    #[test]
    fn an_open_file_reports_its_own_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("password");
        fs::write(&path, b"x").expect("write");
        for (mode, owner_only) in [(0o600, true), (0o400, true), (0o640, false), (0o604, false)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
            let file = File::open(&path).expect("open");
            assert_eq!(
                file_is_owner_only(&file).expect("mode"),
                owner_only,
                "{mode:o}"
            );
        }
    }

    #[test]
    fn a_stale_temporary_from_a_crash_does_not_block_the_next_write() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        fs::write(temporary_path(&path).expect("named"), b"half written").expect("plant");
        write_atomically_at(&path, b"complete").expect("write");
        assert_eq!(read_bounded(&path, 64).expect("read"), b"complete");
    }

    #[test]
    fn reads_are_capped_and_missing_files_are_told_apart() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("big");
        fs::write(&path, vec![7_u8; 4097]).expect("write");
        assert!(matches!(
            read_bounded(&path, 4096),
            Err(ReadError::TooLarge)
        ));
        assert_eq!(read_bounded(&path, 4097).expect("at the cap").len(), 4097);
        let missing = directory.path().join("missing");
        assert!(matches!(
            read_bounded(&missing, 10),
            Err(ReadError::NotFound)
        ));
    }

    #[test]
    fn removing_twice_is_fine() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.locator-10");
        write_atomically_at(&path, b"x").expect("write");
        remove_at(&path).expect("remove");
        remove_at(&path).expect("remove again");
        assert!(!path.exists());
    }

    #[test]
    fn create_new_refuses_an_existing_file_and_leaves_it_unchanged() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        create_new_atomically_at(&path, b"first").expect("create");
        let error = create_new_atomically_at(&path, b"second").expect_err("exists");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(read_bounded(&path, 64).expect("read"), b"first");
        assert!(!temporary_path(&path).expect("named").exists());
        assert!(is_owner_only(&path).expect("mode"));
    }

    #[test]
    fn the_mutators_act_on_the_file_their_target_names() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = directory.path().join("profile.db");
        let key_file = directory.path().join("profile.db.rootkey");
        let mut lock = ProfileLock::acquire(&database).expect("lock");

        create_new_atomically(lock.sibling_target(SiblingFile::KeyFile), b"first").expect("create");
        assert_eq!(read_bounded(&key_file, 64).expect("read"), b"first");
        write_atomically(lock.sibling_target(SiblingFile::KeyFile), b"second").expect("replace");
        assert_eq!(read_bounded(&key_file, 64).expect("read"), b"second");
        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("remove");
        assert!(!key_file.exists());
    }

    /// Every name of a profile `<dir>/profilex`: the database, the lock
    /// sidecar, every sibling file, and each with `.tmp` and `.tmp-7`.
    fn populate_profilex(directory: &Path) {
        let mut tails = vec![String::new(), ".lock".to_owned()];
        tails.extend(
            target::every_sibling_file()
                .into_iter()
                .map(SiblingFile::suffix),
        );
        for tail in tails {
            for temporary in ["", ".tmp", ".tmp-7"] {
                let name = format!("profilex{tail}{temporary}");
                fs::write(directory.join(name), b"victim").expect("victim file");
            }
        }
    }

    fn listing_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
        let mut listing: Vec<(String, Vec<u8>)> = fs::read_dir(directory)
            .expect("list")
            .map(|entry| {
                let entry = entry.expect("entry");
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, fs::read(entry.path()).expect("read"))
            })
            .filter(|(name, _)| name.starts_with("profilex"))
            .collect();
        listing.sort();
        listing
    }

    /// Criterion 7d (review SL-PS865 r2 A): every target the lock of
    /// `<dir>/profile` can mint, written and removed, leaves every file of the
    /// fully populated profile `<dir>/profilex` beside it as it was.
    #[test]
    fn every_target_of_one_profile_leaves_a_populated_neighbour_untouched() {
        let directory = tempfile::tempdir().expect("tempdir");
        populate_profilex(directory.path());
        let before = listing_of(directory.path());
        let mut lock = ProfileLock::acquire(&directory.path().join("profile")).expect("lock");

        for file in target::every_sibling_file() {
            if file == SiblingFile::AttemptList {
                let prepared = crate::keystore::PreparedLocator::for_tests(
                    crate::keystore::KeyLocator::new(b"mine".to_vec()),
                );
                let attempt = record_attempt(lock.sibling_target(file), prepared).expect("record");
                drop(attempt);
                let mine = [crate::keystore::KeyLocator::new(b"mine".to_vec())];
                retire_attempts(lock.sibling_target(file), &mine).expect("retire");
                continue;
            }
            write_atomically(lock.sibling_target(file), b"mine").expect("write");
            remove(lock.sibling_target(file)).expect("remove");
        }
        remove(lock.database_target()).expect("remove the database");

        assert_eq!(listing_of(directory.path()), before);
    }

    #[test]
    fn the_database_target_removes_the_database_and_leaves_the_lock_sidecar() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = directory.path().join("profile.db");
        fs::write(&database, b"database").expect("database file");
        let mut lock = ProfileLock::acquire(&database).expect("lock");

        remove(lock.database_target()).expect("remove");

        assert!(!database.exists());
        assert!(directory.path().join("profile.db.lock").exists());
    }

    #[test]
    fn a_path_without_a_file_name_is_refused() {
        for path in [Path::new(".."), Path::new("/")] {
            let error = write_atomically_at(path, b"x").expect_err("no file name");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }
}
