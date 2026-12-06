// SPDX-License-Identifier: AGPL-3.0-only
//! Small private files next to the database: the wrapped root key and the factor locators.
//!
//! They live outside `SQLCipher` because they are needed to open it. None of them is a secret by
//! itself (ADR 0008 section 2.1), but they are kept owner-only and replaced atomically, so a crash
//! never leaves a half-written key file:
//!
//! 1. the new content is written to `<file>.tmp`, created exclusively (`O_CREAT | O_EXCL`) with
//!    mode **0600** on unix;
//! 2. the temporary file is `fsync`ed;
//! 3. it is renamed over `<file>` (atomic on the same file system);
//! 4. the directory is `fsync`ed (unix), so the rename itself is durable.
//!
//! Steps 2 to 4, the link of an exclusive create and every removal of a key file are the commits of
//! the one barrier, module `barrier` (unix); every mutation is bound to the profile lock; off unix
//! all of it answers [`io::ErrorKind::Unsupported`] (reasons: ADR 0008 section 2.10).
//!
//! "Owner-only" needs a volume that keeps an owner and enforces the mode it shows. On a volume that
//! does not (module `volume`: on macOS a `noowners` or a non-local mount; on Linux every type that
//! fails the two gates, the type the mount table names on a closed list of local types and the
//! `f_type` magic of that type, such as a network or host share, FUSE, an overlay or an unknown
//! type) the profile lock, [`create_new_private`], [`check_profile_directory`], the two owner-only
//! checks, [`restrict_to_owner`] and every read of module `read` answer `Unsupported` as well, so
//! no profile is created, opened or read there. A file the user names (module `user_file`) is no
//! secret and is still written there.
//!
//! On macOS "owner-only" also needs an extended access control list without an "allow" entry
//! (module `acl`): the two checks judge the list of the open file, every file created here and the
//! lock sidecar lose any entry at once, and [`restrict_to_owner`] removes the entries too.
//!
//! Every read of a key file, a locator or the attempt list ([`read_bounded`], module `read`)
//! judges the descriptor it reads: never through a link, a regular file, on a volume that keeps
//! owners, and on macOS without an "allow" entry. A refusal fails the read, and so the unlock:
//! only wide mode bits are reported and set back after a successful unlock.
//!
//! "Owner-only" lasts only while no other user can change the directory: [`create_new_private`],
//! [`check_profile_directory`] and the profile lock refuse a profile directory that is not the
//! user's own, that others may write, or (macOS) whose list grants access, and one below a
//! directory another user may change (module `directory`); a key-file write, a write of the
//! attempt list, the promotion of the staging database and the open of the database are refused
//! once the path names another directory than the one the lock judged.

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) mod acl;
mod attempt_list;
#[cfg(unix)]
mod barrier;
pub(crate) mod directory;
#[cfg(any(test, not(unix)))]
pub(crate) mod off_unix;
mod promotion;
mod read;
mod target;
mod temporaries;
mod user_file;
pub(crate) mod volume;

pub use attempt_list::{
    ATTEMPT_LIST_MAX_LEN, AttemptEntry, AttemptList, AttemptOrigin, MAX_ATTEMPTS,
    MalformedAttemptList, RecordAttemptError, RecordedAttempt, RemoveAnywayError, record_attempt,
    record_superseded_name, remove_attempts_anyway, retire_attempts,
};
pub use promotion::{StagingPromotion, promote_staging};
pub use read::{ReadError, read_bounded};
#[cfg(test)]
pub(crate) use target::every_sibling_file;
pub use target::{KeyFileTarget, SiblingFile, TargetRole};
pub use user_file::write_user_file;

#[cfg(unix)]
use barrier::{link, remove_durably, remove_temporary, replace};
#[cfg(not(unix))]
use off_unix::{
    create_exclusive, link, metadata_is_owner_only, remove_durably, remove_temporary, replace,
    restrict,
};
#[cfg(all(not(unix), feature = "test-support"))]
use off_unix::{permission_bits_of, widen};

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
/// steps and the guarantees to concurrent callers).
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
    replace(&temporary, path)
}

/// [`create_new_atomically`] on a path, private like [`write_atomically_at`]:
/// the complete, synced temporary file is hard-linked to `path` (an
/// exclusive, atomic create) and then removed, through the barrier. For a file
/// that must never be overwritten by mistake, such as the key file of a new
/// profile.
///
/// **Concurrent callers.** Every call writes its own temporary file,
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
    link(&temporary, path)
}

/// Writes `bytes` to a temporary file next to `path` whose name no other
/// caller can hold: `<file>.tmp-<n>` is created exclusively, and a name that
/// exists is skipped, never removed or reused. The file is synced; one that
/// could not be written is removed again. Also the temporary of a file the user
/// names (module `user_file`), which no other caller may hold either. The
/// volume is not asked here (module `volume`): the lock of a key file's profile
/// already refused a volume without owners, and a file the user names may be
/// written on one.
fn write_unique_temporary(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let base = temporary_path(path)?;
    for _ in 0..MAX_TEMPORARY_ATTEMPTS {
        let number = NEXT_TEMPORARY_NUMBER.fetch_add(1, Ordering::Relaxed);
        let temporary = temporaries::numbered_path(&base, &number.to_string());
        match create_exclusive(&temporary) {
            Ok(file) => {
                // The handle is closed inside `write_and_sync` before any
                // removal, so the removal also works where an open file
                // cannot be deleted.
                if let Err(error) = write_and_sync(file, bytes) {
                    let _ = remove_temporary(&temporary);
                    return Err(error);
                }
                return Ok(temporary);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(
        "no free name for a temporary file after many tries",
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
    match remove_temporary(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = create_exclusive(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(temporary)
}

/// Creates `path` exclusively (`O_CREAT | O_EXCL`) with mode **0600** on unix
/// and returns the open file (the caller writes and syncs it). Off unix, and in
/// a directory on a volume that module `volume` refuses (one that may not keep
/// or enforce the owner of a file), nothing makes the file owner-only, so
/// nothing is created. Used by the store for the database file next to the key
/// files. A directory that another user
/// could change, or above which another user could change a directory, is
/// refused too (module `directory`; on macOS that includes an access control
/// list that may grant access), before anything is created in it.
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`] when `path` exists,
/// [`io::ErrorKind::Unsupported`] off unix and on a volume that ignores file
/// ownership, [`io::ErrorKind::PermissionDenied`] for a directory the rules of
/// module `directory` refuse, or any I/O failure; `path` is then absent.
pub fn create_new_private(path: &Path) -> io::Result<File> {
    volume::refuse_ownerless_volume_of_directory_of(path)?;
    directory::judge_directory_of(path)?;
    create_exclusive(path)
}

/// Whether the directory of the profile whose database is `database` may hold
/// it: a volume that keeps file ownership, and a directory that no other user
/// can change, below directories no other user can change (module `directory`;
/// on macOS no access control list that grants another user anything), whose
/// profile files are the user's own regular files on that volume, those opened
/// in place with no second name (`directory::judge_entries_of`). Reads
/// only; the checks are those [`create_new_private`] and the profile lock make
/// before they create a file, asked first so that a first run is refused
/// before it shows anything.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] on a volume that module `volume` refuses,
/// [`io::ErrorKind::PermissionDenied`] for a directory the rules of module
/// `directory` refuse, or the error of a read.
pub fn check_profile_directory(database: &Path) -> io::Result<()> {
    volume::refuse_ownerless_volume_of_directory_of(database)?;
    let directory = directory::judge_directory_of(database)?;
    directory::judge_entries_of(database, directory)
}

/// [`remove`] on a path, private like [`write_atomically_at`]: the removal
/// commit of the barrier.
fn remove_at(path: &Path) -> io::Result<()> {
    remove_durably(path)
}

/// Whether only the owner may read or write `path` (mode `0o077` bits clear
/// on unix): `false` names wide bits only, which a caller reports and sets
/// back. A path that names no regular file (a FIFO, a socket, a device) is
/// refused, whatever its bits. Off unix nothing proves it, so there is no
/// answer; nor on a volume that module `volume` refuses, which is asked only
/// when the bits say yes. On macOS the file is opened read-only and judged on
/// that one descriptor: an access control list that may grant access is a
/// refusal, not `false` (a profile file is never read or opened past one,
/// module `read`), then [`file_is_owner_only`] judges bits and volume.
///
/// # Errors
///
/// The file's metadata cannot be read; [`io::ErrorKind::InvalidInput`] for a
/// path that names no regular file; [`io::ErrorKind::Unsupported`] off unix
/// and on a volume that module `volume` refuses, never `true`; on macOS
/// [`io::ErrorKind::PermissionDenied`] for a list that may grant access, and
/// the error of the open or of the list read.
pub fn is_owner_only(path: &Path) -> io::Result<bool> {
    if let Some(file) = acl::open_to_judge(path)? {
        if acl::grants_access(&file)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                read::GRANTING_FILE,
            ));
        }
        return file_is_owner_only(&file);
    }
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            read::NOT_A_REGULAR_FILE,
        ));
    }
    if !metadata_is_owner_only(&metadata)? {
        return Ok(false);
    }
    volume::refuse_ownerless_volume_at(path)?;
    Ok(true)
}

/// Like [`is_owner_only`], for a file that is already open: the answer is
/// about that file, not about whatever the path names a moment later (the
/// password file of the CLI). On macOS an access control list with an "allow"
/// entry, or an entry of an unknown kind, makes the answer `false`.
///
/// # Errors
///
/// The file's metadata cannot be read; [`io::ErrorKind::Unsupported`] off
/// unix and on a volume that module `volume` refuses, never `true`; on macOS
/// the list cannot be read.
pub fn file_is_owner_only(file: &File) -> io::Result<bool> {
    if !metadata_is_owner_only(&file.metadata()?)? {
        return Ok(false);
    }
    volume::refuse_ownerless_volume_of(file)?;
    if acl::grants_access(file)? {
        return Ok(false);
    }
    Ok(true)
}

/// Sets `path` back to owner-only (0600 on unix). Called only after a
/// successful unlock (ADR 0008 section 2.10). On macOS every entry of its
/// access control list is removed as well, and the file is judged again on the
/// same descriptor.
///
/// # Errors
///
/// The permissions cannot be changed; [`io::ErrorKind::Unsupported`] off unix
/// and on a volume that module `volume` refuses (the mode is then left as it
/// is), never success; on macOS the list cannot be cleared, or
/// [`io::ErrorKind::PermissionDenied`] when the file is still not owner-only.
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    volume::refuse_ownerless_volume_at(path)?;
    restrict(path)?;
    if let Some(file) = acl::open_to_judge(path)? {
        acl::clear_and_verify(&file)?;
        if !file_is_owner_only(&file)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the file is still not owner-only after the restriction",
            ));
        }
    }
    Ok(())
}

/// The permission bits of `path` (unix); `0o600` where the platform keeps none,
/// so a caller reads one answer on every platform. Test support for the mode
/// tests of `pigeon-store` and `pigeon-sdk`, which must not carry
/// platform cfg themselves (spec section 2.2). Compiled only with the
/// `test-support` feature, which the other crates enable under
/// `[dev-dependencies]` only.
///
/// # Errors
///
/// The file's metadata cannot be read.
#[cfg(feature = "test-support")]
pub fn permission_bits(path: &Path) -> io::Result<u32> {
    fs::metadata(path).map(|metadata| permission_bits_of(&metadata))
}

/// Widens `path` so the group and others may read it, for the tests that check a
/// wide key file is reported and then tightened. Returns `false` off unix,
/// where the platform keeps no permission bits: such a build has nothing to
/// widen (and creates no key file at all). Compiled only with the
/// `test-support` feature, like [`permission_bits`].
///
/// # Errors
///
/// The file's permissions cannot be read or changed.
#[cfg(feature = "test-support")]
pub fn widen_permission_bits(path: &Path) -> io::Result<bool> {
    widen(path)
}

/// `<file>.tmp` next to `path`; a path without a file name (`..`, `/`) is
/// refused instead of writing a file called `.tmp`.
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
#[cfg(any(unix, test, feature = "test-support"))]
const OWNER_ONLY_MODE: u32 = 0o600;
/// The mode the mode tests widen a key file to: readable by the group and by
/// others.
#[cfg(unix)]
#[cfg(any(test, feature = "test-support"))]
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

/// Creates `path` exclusively with mode 0600, then clears its access control
/// list (module `acl`; an entry inherited from the directory is gone before the
/// file is written).
#[cfg(unix)]
fn create_exclusive(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one exclusive opener of a temporary: a new file, owner-only, never one that is there"
    )]
    let created = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(OWNER_ONLY_MODE)
        .open(path);
    kept_or_removed(path, created, acl::clear_and_verify)
}

/// The file `created` once `check` passed on it; a new file that fails the
/// check is closed and removed again before the error returns, so no file
/// whose list could not be cleared stays behind.
#[cfg(unix)]
fn kept_or_removed(
    path: &Path,
    created: io::Result<File>,
    check: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<File> {
    let file = created?;
    match check(&file) {
        Ok(()) => Ok(file),
        Err(error) => {
            drop(file);
            let _ = remove_temporary(path);
            Err(error)
        }
    }
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "one fallible signature on every platform: off unix the answer is `Unsupported`"
)]
fn metadata_is_owner_only(metadata: &fs::Metadata) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    Ok(metadata.permissions().mode() & GROUP_AND_OTHER_BITS == NO_BITS)
}

#[cfg(all(unix, feature = "test-support"))]
fn permission_bits_of(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & ALL_PERMISSION_BITS
}

#[cfg(unix)]
#[cfg(any(test, feature = "test-support"))]
fn widen(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    #[expect(
        clippy::disallowed_methods,
        reason = "the test-support widening of a key file, so a test can plant a too-open mode"
    )]
    let widened = fs::set_permissions(path, fs::Permissions::from_mode(WIDENED_MODE));
    widened?;
    Ok(true)
}

#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one restriction of a key file to its owner (mode 0600)"
    )]
    let restricted = fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY_MODE));
    restricted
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

    /// A 0600 FIFO at the path of a profile file is no file that is owner-only:
    /// the answer is a refusal on every unix target, never `true`, as it is on
    /// macOS, where the path is opened to be judged.
    #[cfg(unix)]
    #[test]
    fn a_fifo_with_owner_only_bits_is_refused_by_path() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db");
        let status = crate::test_files::command("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(&path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo");
        let bits = fs::symlink_metadata(&path)
            .expect("lstat")
            .permissions()
            .mode();
        assert_eq!(bits & 0o777, 0o600);

        let refusal = is_owner_only(&path).expect_err("a FIFO is no regular file");

        assert_eq!(refusal.kind(), io::ErrorKind::InvalidInput);
    }

    /// The test-support widening opens a written key file to the group and
    /// others: it answers `true` and the file is no longer owner-only. Compiled
    /// in every unit test build, so `widen` is tested without the
    /// feature.
    #[cfg(unix)]
    #[test]
    fn widening_a_written_key_file_opens_it_to_the_group_and_others() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"wrap").expect("write");
        assert!(is_owner_only(&path).expect("mode"));

        assert!(widen(&path).expect("widened"));

        assert!(!is_owner_only(&path).expect("mode"));
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, WIDENED_MODE);
    }

    /// The rename is durable only once its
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
        crate::test_files::set_permissions(directory.path(), fs::Permissions::from_mode(0o300))
            .expect("chmod");
        let mode_binds = fs::read_dir(directory.path()).is_err();
        let written = write_atomically_at(&path, b"list");
        // Restored before any assertion, so the temporary directory is removed.
        crate::test_files::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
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
        crate::test_files::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .expect("chmod");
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
        crate::test_files::write(&path, b"x").expect("write");
        for (mode, owner_only) in [(0o600, true), (0o400, true), (0o640, false), (0o604, false)] {
            crate::test_files::set_permissions(&path, fs::Permissions::from_mode(mode))
                .expect("chmod");
            let file = File::open(&path).expect("open");
            assert_eq!(
                file_is_owner_only(&file).expect("mode"),
                owner_only,
                "{mode:o}"
            );
        }
    }

    /// A new file whose access control list check fails is removed again
    /// before the error returns; one that passes is kept (the control).
    #[cfg(unix)]
    #[test]
    fn a_new_file_that_fails_its_check_is_removed() {
        let directory = tempfile::tempdir().expect("tempdir");
        let kept = directory.path().join("profile.db.tmp-1");
        crate::test_files::write(&kept, b"").expect("file");
        let file = kept_or_removed(&kept, File::open(&kept), |_| Ok(())).expect("kept");
        drop(file);
        assert!(kept.exists(), "control: a passing check keeps the file");

        let removed = directory.path().join("profile.db.tmp-2");
        crate::test_files::write(&removed, b"").expect("file");
        let error = kept_or_removed(&removed, File::open(&removed), |_| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "planted"))
        })
        .expect_err("refused");

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!removed.exists());
    }

    #[test]
    fn a_stale_temporary_from_a_crash_does_not_block_the_next_write() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        crate::test_files::write(temporary_path(&path).expect("named"), b"half written")
            .expect("plant");
        write_atomically_at(&path, b"complete").expect("write");
        assert_eq!(read_bounded(&path, 64).expect("read"), b"complete");
    }

    #[test]
    fn reads_are_capped_and_missing_files_are_told_apart() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("big");
        crate::test_files::write(&path, vec![7_u8; 4097]).expect("write");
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
                crate::test_files::write(directory.join(name), b"victim").expect("victim file");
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

    /// Every target the lock of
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
        crate::test_files::write(&database, b"database").expect("database file");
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

    /// Whether `error` is the refusal of the Linux volume gate for a type not on
    /// its list.
    #[cfg(target_os = "linux")]
    fn is_refused_volume(error: &io::Error) -> bool {
        error.kind() == io::ErrorKind::Unsupported
            && error.to_string() == volume::linux::UNKNOWN_TYPE
    }

    /// Every caller asks the Linux volume gate: `/proc/self/environ` is a
    /// regular file of mode 0400 that the bits alone call owner-only, on procfs,
    /// which the gate refuses; so does a file to be created in `/proc/self`.
    #[cfg(target_os = "linux")]
    #[test]
    fn every_caller_refuses_a_file_on_a_volume_the_linux_gate_refuses() {
        use std::os::unix::fs::PermissionsExt as _;
        let environ = Path::new("/proc/self/environ");
        let metadata = fs::metadata(environ).expect("metadata");
        assert!(metadata.is_file());
        assert_eq!(
            metadata.permissions().mode() & 0o777,
            0o400,
            "the bits say owner-only"
        );

        let refusal = is_owner_only(environ).expect_err("by path");
        assert!(is_refused_volume(&refusal), "{refusal}");
        let open = File::open(environ).expect("open");
        let refusal = file_is_owner_only(&open).expect_err("the open file");
        assert!(is_refused_volume(&refusal), "{refusal}");
        let refusal = restrict_to_owner(environ).expect_err("restrict");
        assert!(is_refused_volume(&refusal), "{refusal}");
        let refusal = create_new_private(Path::new("/proc/self/x")).expect_err("create");
        assert!(is_refused_volume(&refusal), "{refusal}");
        let refusal = check_profile_directory(Path::new("/proc/self/x.db")).expect_err("check");
        assert!(is_refused_volume(&refusal), "{refusal}");
    }
}
