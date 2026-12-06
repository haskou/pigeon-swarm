// SPDX-License-Identifier: AGPL-3.0-only
//! The single-open lock of a profile file.
//!
//! A profile keeps exactly one linking state (rule A1 of ADR 0025 section 2.8.4, which holds
//! the reason): while one handle holds the lock, no other open of the profile succeeds.
//!
//! The lock is an advisory whole-file lock (`flock` on unix, `LockFileEx` on Windows, through
//! [`File::try_lock`]) on the sidecar `<db>.lock`. It is taken per open file description, so it
//! refuses a second open in the same process as well as one in another process. The operating
//! system releases it when the handle is dropped or the process ends, however it ends. The
//! sidecar is never deleted and holds no data (ADR 0008 section 2.10).
//!
//! Platforms without file locks (the browser) report [`LockError::Io`]. A native target the
//! rule of [`crate::target_gate`] does not admit (every one but Linux) gets
//! [`LockError::TargetRefused`] before the path is looked at, before the sidecar is created and
//! before any lock is tried: no profile is opened or created there. A directory on a volume that
//! may not keep or enforce the owner of a file (`key_files/volume.rs`: on macOS a `noowners` or
//! non-local mount, on Linux every type the two gates refuse, a network or host share, FUSE, an
//! overlay or an unknown type) gets [`LockError::Io`] before the sidecar is created: no file there
//! is owner-only. So does a
//! directory another user could change, or one below a directory another user could change
//! (`key_files/directory.rs`; on macOS that includes an access control list that may grant access),
//! and the sidecar loses any entry of its own list once it is open. That check also keeps the
//! files `SQLite` creates there itself (the journal) from inheriting an entry or being planted by
//! another user while the lock is held, and the lock keeps the identity of the directory it judged:
//! a key-file write, a write of the attempt list, the promotion of the staging database and the
//! open of the database are refused once the path names another directory
//! ([`ProfileLock::verify_directory`]). The sidecar is opened without following a link and must be
//! a regular file.

use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

use crate::key_files::directory::{self, DirectoryIdentity};
use crate::key_files::{acl, volume};
use crate::target_gate::{self, ClearedTarget, TargetRefused};

pub(crate) mod reserved_names;

/// Suffix of the sidecar file that carries the lock, appended to the database
/// path. A key-file target never names it (`key_files::KeyFileTarget`).
pub(crate) const LOCK_SUFFIX: &str = ".lock";

/// [`LOCK_SUFFIX`] as the extension of the sidecar's path.
const LOCK_EXTENSION: &str = "lock";

/// Why the lock of a profile file could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another handle, in this process or another one, holds the lock.
    #[error("the profile file is already open")]
    AlreadyHeld,
    /// The sidecar file could not be created, or the system has no file locks.
    #[error("the lock file of the profile could not be used")]
    Io(#[source] io::Error),
    /// This native target is not admitted ([`crate::target_gate`]): nothing was
    /// looked at or created. Prints the one line of [`TargetRefused`].
    #[error(transparent)]
    TargetRefused(TargetRefused),
}

/// The held lock of one profile file. Dropping it releases the lock.
///
/// Holds no secret; keep it as long as the profile is open, and drop it after
/// the database is closed.
///
/// [`ProfileLock::acquire`] is the only constructor, and the type is neither
/// `Clone` nor `Default`: a value of it proves the lock of its database is
/// held ("forged lock"). The database it was taken for is kept
/// private, with no getter, and is not printed by `Debug`: it is only ever
/// compared ([`ProfileLock::is_lock_of`]).
pub struct ProfileLock {
    /// Kept only so the lock lives as long as the handle does.
    _file: File,
    /// The canonical path of the database the lock was taken for, as
    /// [`canonical_database_path`] returned it at acquire.
    canonical_database: PathBuf,
    /// The identity of the profile directory judged at acquire
    /// (`key_files/directory.rs`), checked again before every key-file write.
    directory: DirectoryIdentity,
}

/// Shows neither the database path nor the sidecar file (whose `Debug` names
/// its path): the path names the profile, and the type has no getter for it.
impl fmt::Debug for ProfileLock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileLock")
            .finish_non_exhaustive()
    }
}

/// The path of the sidecar that carries the lock of `database_path`.
#[must_use]
pub fn lock_path(database_path: &Path) -> PathBuf {
    let mut name = database_path.as_os_str().to_owned();
    name.push(LOCK_SUFFIX);
    PathBuf::from(name)
}

/// The database whose sidecar is `sidecar`: the sidecar's path without its
/// last extension, which must be the one of [`LOCK_SUFFIX`].
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a path whose last extension is another.
fn database_of_sidecar(sidecar: &Path) -> io::Result<PathBuf> {
    if sidecar
        .extension()
        .is_some_and(|extension| extension == LOCK_EXTENSION)
    {
        Ok(sidecar.with_extension(""))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not the lock file of a profile",
        ))
    }
}

/// The canonical path of the database at `database_path`, from which the
/// sidecar of the lock and the names of the key files are derived (one base
/// for the lock, the key-file targets and every reader of the key files, so two
/// spellings of one database read and write the same key file).
///
/// Two spellings of one database through a symlink (a linked database file, or
/// a database in a linked directory) would otherwise get two sidecars, and so
/// two locks, and a second open would slip past the single-open rule of ADR
/// 0025 section 2.8.4). The whole
/// path is resolved when the database is there; while it is not yet created
/// only the directory is resolved, since the file itself cannot be.
///
/// A path without a file name is refused before either probe: there is no
/// sidecar to name beside it, and the answer must not depend on what the
/// directory it names would allow.
///
/// A dangling symlink is refused too: resolving only its
/// directory would name the key files after the link while the database
/// lands on the link's target, so the next open, which resolves the whole
/// path, would find no key file. A profile can never be created through such
/// a link anyway: the exclusive create of the database refuses a symlink.
///
/// The database file name is held to the rule of module `reserved_names`:
/// printable ASCII without `< > : " / \ | ? * ~`, no trailing `.` or space, no DOS device
/// stem, and no tail of a file beside a profile (`.lock`, `.rootkey`,
/// `.locator-<kk>`, `-wal`, `-shm`, `-journal`, `.creating`, `.tmp`,
/// `.tmp-<n>`, any ASCII case). Otherwise the database would take a lock that
/// is not the lock of the profile whose file it is, or a name a file system
/// treats as another one, and its removal would remove a file of that
/// profile. The spelled name is checked before any probe of the file system,
/// the canonical name after it.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] for a path without a file name, a dangling
/// symlink or a file name the rule refuses; the error of the
/// canonicalization otherwise (a missing directory, no permission).
pub fn canonical_database_path(database_path: &Path) -> io::Result<PathBuf> {
    if let Some(spelled) = database_path.file_name() {
        refuse_unless_allowed(Some(spelled))?;
    }
    let canonical = resolve_database_path(database_path)?;
    refuse_unless_allowed(canonical.file_name())?;
    Ok(canonical)
}

/// The canonical path of `database_path` by the rules of
/// [`canonical_database_path`], before the check of its file name.
fn resolve_database_path(database_path: &Path) -> io::Result<PathBuf> {
    let file_name = database_path.file_name().ok_or_else(|| {
        let shown = database_path.display();
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the profile path `{shown}` has no file name"),
        )
    })?;
    if database_path.exists() {
        return std::fs::canonicalize(database_path);
    }
    if std::fs::symlink_metadata(database_path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the profile path is a symlink to nothing",
        ));
    }
    let parent = database_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(std::fs::canonicalize(parent)?.join(file_name))
}

/// Refuses a database file name that is missing (a symlink to the root) or
/// that `reserved_names::is_allowed_database_name` refuses.
fn refuse_unless_allowed(file_name: Option<&std::ffi::OsStr>) -> io::Result<()> {
    let allowed = file_name
        .is_some_and(|name| reserved_names::is_allowed_database_name(name.as_encoded_bytes()));
    if !allowed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the profile file name is not a plain ASCII name apart from the files beside a profile",
        ));
    }
    Ok(())
}

impl ProfileLock {
    /// Takes the lock of the profile whose database is `database_path`,
    /// creating the sidecar `<db>.lock` when it is not there. Never blocks.
    ///
    /// The sidecar is derived from the canonical path of `database_path`, so
    /// every spelling of one database through a symlink takes the one lock.
    ///
    /// # Errors
    /// [`LockError::TargetRefused`] on a native target the rule does not admit
    /// ([`crate::target_gate`]), before the path is looked at;
    /// [`LockError::AlreadyHeld`] when another handle holds the lock;
    /// [`LockError::Io`] when the path of the database cannot be canonicalized
    /// or has no file name, when the sidecar cannot be created or restricted to
    /// its owner, when module `volume` refuses the volume of the profile, or
    /// when the system has no file locks.
    pub fn acquire(database_path: &Path) -> Result<Self, LockError> {
        Self::acquire_after(target_gate::clear_this_build(), database_path)
    }

    /// [`ProfileLock::acquire`] with the clearance of the target given: the
    /// refusal is the first statement, before the path is looked at.
    fn acquire_after(
        clearance: Result<ClearedTarget, TargetRefused>,
        database_path: &Path,
    ) -> Result<Self, LockError> {
        let _cleared = clearance.map_err(LockError::TargetRefused)?;
        let canonical = canonical_database_path(database_path).map_err(LockError::Io)?;
        let (file, directory) = open_sidecar(&lock_path(&canonical)).map_err(LockError::Io)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                _file: file,
                canonical_database: canonical,
                directory,
            }),
            Err(TryLockError::WouldBlock) => Err(LockError::AlreadyHeld),
            Err(TryLockError::Error(error)) => Err(LockError::Io(error)),
        }
    }

    /// Whether this is the lock of the database at `database_path`: the
    /// canonical path of `database_path`, by the same rule as at acquire, is
    /// the one this lock was taken for. Every spelling of one database through
    /// a symlink is accepted, as at acquire.
    ///
    /// Fails closed: a path that cannot be canonicalized (a
    /// missing parent directory, no file name, no permission) is `false`, never
    /// an error the caller could treat as a pass.
    #[must_use]
    pub fn is_lock_of(&self, database_path: &Path) -> bool {
        canonical_database_path(database_path)
            .is_ok_and(|canonical| canonical == self.canonical_database)
    }

    /// The canonical path of the database this lock was taken for: the base
    /// of every key-file target minted from it. Crate-private, so no other
    /// crate gets a path from a lock.
    pub(crate) fn canonical_database(&self) -> &Path {
        &self.canonical_database
    }

    /// Judges the profile directory again and refuses it when it is no longer
    /// the directory judged at acquire: asked before every key-file write,
    /// every write of the attempt list, the promotion of the staging database,
    /// and (by `pigeon-store`) the open of the database. Reads only.
    ///
    /// # Errors
    /// [`io::ErrorKind::PermissionDenied`] for another directory or one the
    /// rules refuse now; the error of the judgement otherwise.
    pub fn verify_directory(&self) -> io::Result<()> {
        verify_directory(&self.canonical_database, self.directory)
    }
}

/// The refusal of a key-file write in another directory than the one the lock
/// judged: no path.
const DIRECTORY_REPLACED: &str =
    "the profile directory is no longer the directory its lock was taken in";

/// The work of [`ProfileLock::verify_directory`] on plain values. A directory
/// that is gone passes: nothing can be written into it and a removal finds
/// nothing there, and only root or the user, who alone may change the
/// directories above it (judged at acquire), could put one back.
fn verify_directory(canonical_database: &Path, judged: DirectoryIdentity) -> io::Result<()> {
    match directory::judge_directory_of(canonical_database) {
        Ok(identity) if identity == judged => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            DIRECTORY_REPLACED,
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// The refusal of a sidecar name that is there and is not a regular file.
const SIDECAR_NOT_A_FILE: &str = "the lock file of the profile is not a regular file";

/// Opens the sidecar for writing without truncating it, owner-only, never
/// through a link (unix), and answers it with the identity of the directory it
/// is in; refused before the open where the owner-only restriction is not
/// supported, where module `volume` refuses the volume of its directory, where
/// the directory or one above it could be changed by another user
/// (`key_files/directory.rs`), where the name is there and is no regular
/// file (a FIFO would block the open), and where a file of the profile beside
/// it may have been planted (`directory::judge_entries_of`: another owner, a
/// link, another volume, a second name of a file opened in place, this
/// sidecar among them). The volume is asked again on the open
/// file, which must be a regular file: that answer is about the sidecar itself;
/// and the sidecar's own list is cleared and read again (`key_files/acl.rs`).
fn open_sidecar(path: &Path) -> io::Result<(File, DirectoryIdentity)> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    restrict_to_owner(&mut options)?;
    volume::refuse_ownerless_volume_of_directory_of(path)?;
    let directory = directory::judge_directory_of(path)?;
    refuse_irregular_sidecar(std::fs::symlink_metadata(path).map(|named| named.is_file()))?;
    directory::judge_entries_of(&database_of_sidecar(path)?, directory)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one opener of the lock sidecar: created owner-only, never truncated"
    )]
    let opened = options.open(path);
    let sidecar = judge_opened_sidecar(opened)?;
    volume::refuse_ownerless_volume_of(&sidecar)?;
    acl::clear_and_verify(&sidecar)?;
    Ok((sidecar, directory))
}

/// The answer of the open of the sidecar, judged on the descriptor: what was
/// opened must be a regular file (a name swapped between the `lstat` and the
/// open is refused); the error of the open stays its error.
fn judge_opened_sidecar(opened: io::Result<File>) -> io::Result<File> {
    let sidecar = opened?;
    refuse_irregular_sidecar(sidecar.metadata().map(|opened| opened.is_file()))?;
    Ok(sidecar)
}

/// The refusal of a sidecar name that is there and names no regular file (a
/// link, a directory, a FIFO); a name that is not there yet passes, and so does
/// a regular file. Any other error of the read stays its error.
fn refuse_irregular_sidecar(is_regular_file: io::Result<bool>) -> io::Result<()> {
    match is_regular_file {
        Ok(true) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(false) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            SIDECAR_NOT_A_FILE,
        )),
        Err(error) => Err(error),
    }
}

/// Makes the sidecar created by `options` owner-only (mode 0600) and keeps the
/// open from following a link in the place of the sidecar (`O_NOFOLLOW`): a link
/// planted there would otherwise have its target opened, and its list cleared.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "one fallible signature on every platform: off unix the restriction is `Unsupported`"
)]
fn restrict_to_owner(options: &mut OpenOptions) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    options
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed());
    Ok(())
}

// Off unix nothing restricts the sidecar to its owner yet: the restriction
// answers `Unsupported` (module `key_files::off_unix`), and `open_sidecar`
// propagates it before the open.
#[cfg(not(unix))]
use crate::key_files::off_unix::restrict_sidecar as restrict_to_owner;

#[cfg(test)]
mod target_tests;

#[cfg(all(test, target_os = "macos"))]
mod acl_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn database_in(directory: &tempfile::TempDir) -> PathBuf {
        directory.path().join("profile.db")
    }

    #[test]
    fn the_lock_file_sits_beside_the_database_with_a_lock_suffix() {
        assert_eq!(
            lock_path(Path::new("/data/profile.db")),
            PathBuf::from("/data/profile.db.lock")
        );
    }

    #[test]
    fn a_second_acquire_is_refused_while_the_first_is_held() {
        let directory = tempfile::tempdir().expect("tempdir");
        let first = ProfileLock::acquire(&database_in(&directory)).expect("first lock");
        let second = ProfileLock::acquire(&database_in(&directory));
        assert!(matches!(second, Err(LockError::AlreadyHeld)));
        drop(first);
    }

    #[test]
    fn acquire_succeeds_again_after_the_first_lock_is_dropped() {
        let directory = tempfile::tempdir().expect("tempdir");
        drop(ProfileLock::acquire(&database_in(&directory)).expect("first lock"));
        ProfileLock::acquire(&database_in(&directory)).expect("second lock after the drop");
    }

    #[test]
    fn two_database_paths_lock_independently() {
        let directory = tempfile::tempdir().expect("tempdir");
        let _one = ProfileLock::acquire(&directory.path().join("one.db")).expect("one");
        ProfileLock::acquire(&directory.path().join("two.db")).expect("two");
    }

    #[cfg(unix)]
    #[test]
    fn a_database_path_through_a_symlinked_file_shares_the_lock() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = database_in(&directory);
        crate::test_files::write(&database, b"").expect("database file");
        crate::test_files::symlink("profile.db", directory.path().join("link.db"))
            .expect("symlink");

        let _first = ProfileLock::acquire(&database).expect("lock of the database");

        let second = ProfileLock::acquire(&directory.path().join("link.db"));
        assert!(matches!(second, Err(LockError::AlreadyHeld)));
    }

    #[cfg(unix)]
    #[test]
    fn a_database_path_through_a_symlinked_directory_shares_the_lock() {
        let directory = tempfile::tempdir().expect("tempdir");
        let real = directory.path().join("real");
        crate::test_files::create_dir(&real).expect("real directory");
        crate::test_files::symlink("real", directory.path().join("alias"))
            .expect("symlink to the directory");

        // The database is not created yet: the directory alone carries the
        // canonicalization here.
        let _first = ProfileLock::acquire(&real.join("profile.db")).expect("lock of the database");

        let second = ProfileLock::acquire(&directory.path().join("alias").join("profile.db"));
        assert!(matches!(second, Err(LockError::AlreadyHeld)));
    }

    #[test]
    fn a_database_path_without_a_file_name_is_refused() {
        // `/` exists, but there is no file to put the sidecar beside; the
        // refusal is ours and not whatever the root directory would answer.
        assert!(matches!(
            ProfileLock::acquire(Path::new("/")),
            Err(LockError::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_is_refused_before_any_sidecar_is_made() {
        let directory = tempfile::tempdir().expect("tempdir");
        crate::test_files::symlink("profile.db", directory.path().join("link.db"))
            .expect("symlink");

        let refused = ProfileLock::acquire(&directory.path().join("link.db"));

        assert!(matches!(
            refused,
            Err(LockError::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(!directory.path().join("link.db.lock").exists());
        assert!(!directory.path().join("profile.db.lock").exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_canonical_path_of_a_symlinked_file_is_its_target() {
        let directory = tempfile::tempdir().expect("tempdir");
        crate::test_files::write(database_in(&directory), b"").expect("database file");
        crate::test_files::symlink("profile.db", directory.path().join("link.db"))
            .expect("symlink");

        assert_eq!(
            canonical_database_path(&directory.path().join("link.db")).expect("canonical"),
            canonical_database_path(&database_in(&directory)).expect("canonical"),
        );
    }

    #[test]
    fn a_database_named_like_a_file_beside_a_profile_is_refused_before_any_sidecar_is_made() {
        let directory = tempfile::tempdir().expect("tempdir");
        for name in [
            "profile.db.RootKey",
            "profile.db.Lock",
            "profile.db.Locator-0A",
            "foo-Wal",
            "foo-sHm",
            "foo-Journal",
            "profile.db.Creating",
            "profile.db.rootkey.Tmp",
            "profile.db.rootkey.tmp-7",
            "foo-wal.",
        ] {
            let refused = ProfileLock::acquire(&directory.path().join(name));

            assert!(
                matches!(
                    &refused,
                    Err(LockError::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
                ),
                "{name}: {refused:?}"
            );
        }
        let left: Vec<_> = std::fs::read_dir(directory.path())
            .expect("read directory")
            .collect();
        assert!(left.is_empty(), "no sidecar made: {left:?}");
    }

    #[test]
    fn a_profile_and_one_named_like_its_sidecar_cannot_share_a_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let _foo = ProfileLock::acquire(&directory.path().join("foo")).expect("lock of foo");

        assert!(ProfileLock::acquire(&directory.path().join("foo-wal")).is_err());
        assert!(!directory.path().join("foo-wal.lock").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_reserved_name_is_refused_by_its_target_name() {
        let directory = tempfile::tempdir().expect("tempdir");
        crate::test_files::write(directory.path().join("profile.db.rootkey"), b"")
            .expect("key file");
        crate::test_files::symlink("profile.db.rootkey", directory.path().join("link.db"))
            .expect("symlink");

        assert!(ProfileLock::acquire(&directory.path().join("link.db")).is_err());
        assert!(!directory.path().join("profile.db.rootkey.lock").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_database_name_is_refused_before_any_sidecar_is_made() {
        use std::os::unix::ffi::OsStrExt;
        let directory = tempfile::tempdir().expect("tempdir");
        let name = std::ffi::OsStr::from_bytes(b"profile\xff.db");

        let refused = ProfileLock::acquire(&directory.path().join(name));

        assert!(matches!(
            refused,
            Err(LockError::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("list").count(),
            0
        );
    }

    #[test]
    fn a_stream_alias_or_device_name_takes_no_lock() {
        let directory = tempfile::tempdir().expect("tempdir");
        for name in [
            "profile.db:x",
            "PROFIL~1",
            "NUL",
            "com1.db",
            "foo.creat\u{131}ng",
        ] {
            assert!(
                ProfileLock::acquire(&directory.path().join(name)).is_err(),
                "{name}"
            );
        }
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("list").count(),
            0
        );
    }

    /// The lock asks the Linux volume gate: no sidecar is made in `/proc/self`,
    /// a directory on procfs, which the gate refuses.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_lock_is_taken_on_a_volume_the_linux_gate_refuses() {
        let refusal = ProfileLock::acquire(Path::new("/proc/self/x.db")).expect_err("procfs");
        let LockError::Io(error) = refusal else {
            panic!("not the refusal of the volume: {refusal:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            crate::key_files::volume::linux::UNKNOWN_TYPE
        );
    }

    #[test]
    fn a_missing_directory_is_an_io_error_not_a_held_lock() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("missing").join("profile.db");
        assert!(matches!(ProfileLock::acquire(&path), Err(LockError::Io(_))));
    }

    #[test]
    fn a_lock_is_the_lock_of_the_database_it_was_taken_for() {
        let directory = tempfile::tempdir().expect("tempdir");
        let lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        assert!(lock.is_lock_of(&database_in(&directory)));
    }

    #[test]
    fn a_lock_is_still_the_lock_of_its_database_once_the_file_exists() {
        // Taken before the database is created (only the directory is
        // resolved then), asked after (the whole path is resolved now).
        let directory = tempfile::tempdir().expect("tempdir");
        let lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        crate::test_files::write(database_in(&directory), b"").expect("database file");
        assert!(lock.is_lock_of(&database_in(&directory)));
    }

    #[test]
    fn a_lock_is_not_the_lock_of_another_database_in_the_same_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let lock = ProfileLock::acquire(&directory.path().join("one.db")).expect("lock");
        assert!(!lock.is_lock_of(&directory.path().join("two.db")));
    }

    #[test]
    fn a_lock_is_not_the_lock_of_a_database_in_another_directory() {
        let first = tempfile::tempdir().expect("tempdir");
        let second = tempfile::tempdir().expect("tempdir");
        let lock = ProfileLock::acquire(&database_in(&first)).expect("lock");
        assert!(!lock.is_lock_of(&database_in(&second)));
    }

    #[test]
    fn is_lock_of_is_false_when_the_parent_directory_is_missing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        let missing = directory.path().join("missing").join("profile.db");
        assert!(!lock.is_lock_of(&missing));
    }

    #[test]
    fn is_lock_of_is_false_for_a_path_without_a_file_name() {
        let directory = tempfile::tempdir().expect("tempdir");
        let lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        assert!(!lock.is_lock_of(Path::new("/")));
    }

    #[cfg(unix)]
    #[test]
    fn is_lock_of_accepts_a_spelling_through_a_symlinked_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let real = directory.path().join("real");
        crate::test_files::create_dir(&real).expect("real directory");
        crate::test_files::symlink("real", directory.path().join("alias"))
            .expect("symlink to the directory");

        let lock = ProfileLock::acquire(&real.join("profile.db")).expect("lock");
        assert!(lock.is_lock_of(&directory.path().join("alias").join("profile.db")));
    }

    #[cfg(unix)]
    #[test]
    fn is_lock_of_accepts_a_spelling_through_a_symlinked_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        crate::test_files::write(database_in(&directory), b"").expect("database file");
        crate::test_files::symlink("profile.db", directory.path().join("link.db"))
            .expect("symlink");

        let lock = ProfileLock::acquire(&directory.path().join("link.db")).expect("lock");
        assert!(lock.is_lock_of(&database_in(&directory)));
    }

    #[test]
    fn the_debug_form_of_a_lock_does_not_show_the_database_path() {
        let directory = tempfile::tempdir().expect("tempdir");
        let lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        let shown = format!("{lock:?}");
        assert!(!shown.contains("profile.db"), "{shown}");
        assert!(
            !shown.contains(&*directory.path().to_string_lossy()),
            "{shown}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let _lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        let mode = std::fs::metadata(lock_path(&database_in(&directory)))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// A writable profile directory gets no sidecar: the directory is judged before the open
    /// (`key_files/directory.rs`). The control first: the same directory closed to others.
    #[cfg(unix)]
    #[test]
    fn the_lock_sidecar_refuses_a_directory_others_may_write() {
        let directory = crate::data_dir::private_tempdir().expect("tempdir");
        let sidecar = directory.path().join("profile.db.lock");
        drop(open_sidecar(&sidecar).expect("control: a 0700 directory"));
        crate::test_files::remove_file(&sidecar).expect("remove the control's sidecar");

        crate::data_dir::set_permission_bits(directory.path(), 0o777).expect("chmod 777");
        let refusal = open_sidecar(&sidecar).expect_err("refused");
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert!(!sidecar.exists(), "no sidecar is created");
    }

    /// F8: a sidecar name that is a symbolic link is refused, and the file it points at is left
    /// as it was (its mode, and on macOS its list, are not touched).
    #[cfg(unix)]
    #[test]
    fn a_symlinked_sidecar_is_refused_and_its_target_left_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = crate::data_dir::private_tempdir().expect("tempdir");
        let unrelated = directory.path().join("unrelated");
        crate::test_files::write(&unrelated, b"not a sidecar").expect("unrelated file");
        crate::data_dir::set_permission_bits(&unrelated, 0o644).expect("chmod 644");
        let sidecar = directory.path().join("p2.db.lock");
        crate::test_files::symlink(&unrelated, &sidecar).expect("symlink");

        assert!(
            open_sidecar(&sidecar).is_err(),
            "a linked sidecar is refused"
        );
        let mode = std::fs::metadata(&unrelated)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644, "the target keeps its mode");
    }

    /// F8, the open itself: the options of the sidecar never follow a link in its place, so a
    /// link that appears after the `lstat` is still refused (the kernel's `ELOOP`), and its
    /// target is neither opened nor changed. The control opens the same target by its own name.
    #[cfg(unix)]
    #[test]
    fn the_options_of_the_sidecar_never_open_through_a_link() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = crate::data_dir::private_tempdir().expect("tempdir");
        let unrelated = directory.path().join("unrelated");
        crate::test_files::write(&unrelated, b"not a sidecar").expect("unrelated file");
        crate::data_dir::set_permission_bits(&unrelated, 0o644).expect("chmod 644");
        let link = directory.path().join("p2.db.lock");
        crate::test_files::symlink(&unrelated, &link).expect("symlink");
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(false);
        restrict_to_owner(&mut options).expect("owner-only options");

        crate::test_files::open_with(&options, &unrelated).expect("control: the file by its name");
        let refused = crate::test_files::open_with(&options, &link).expect_err("through a link");
        assert_eq!(
            refused.raw_os_error(),
            Some(rustix::io::Errno::LOOP.raw_os_error()),
            "the kernel refuses the link: {refused}"
        );
        let mode = std::fs::metadata(&unrelated)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644, "the target keeps its mode");
    }

    /// F8, after the open: what was opened is judged again, so a name swapped for something
    /// that is not a regular file between the `lstat` and the open is refused too. A directory
    /// opened read-only stands in for it; the control is a regular file.
    #[cfg(unix)]
    #[test]
    fn what_the_open_answered_is_refused_unless_a_regular_file() {
        let directory = crate::data_dir::private_tempdir().expect("tempdir");
        let regular = directory.path().join("profile.db.lock");
        crate::test_files::write(&regular, b"").expect("a regular file");
        let mut read_only = OpenOptions::new();
        read_only.read(true);

        let file = crate::test_files::open_with(&read_only, &regular).expect("open the file");
        judge_opened_sidecar(Ok(file)).expect("control: a regular file passes");

        let opened =
            crate::test_files::open_with(&read_only, directory.path()).expect("open a dir");
        let refusal = judge_opened_sidecar(Ok(opened)).expect_err("not a regular file");
        assert_eq!(refusal.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(refusal.to_string(), SIDECAR_NOT_A_FILE);

        let failed = judge_opened_sidecar(Err(io::Error::from(io::ErrorKind::NotFound)))
            .expect_err("the error of the open");
        assert_eq!(failed.kind(), io::ErrorKind::NotFound, "stays its error");
    }

    /// A sidecar name that is a FIFO is refused before the open (which would block).
    #[cfg(unix)]
    #[test]
    fn a_sidecar_that_is_not_a_regular_file_is_refused_without_blocking() {
        let directory = crate::data_dir::private_tempdir().expect("tempdir");
        let sidecar = directory.path().join("profile.db.lock");
        let made = crate::test_files::command("mkfifo")
            .arg(&sidecar)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo");
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(open_sidecar(&sidecar).map(drop));
        });
        let opened = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the open does not block");
        assert_eq!(
            opened.expect_err("refused").kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// F6: the identity of the directory the sidecar was opened in no longer matches once another
    /// directory has taken its name; the control matches before.
    #[cfg(unix)]
    #[test]
    fn a_replaced_profile_directory_fails_the_check_of_the_lock() {
        let parent = crate::data_dir::private_tempdir().expect("tempdir");
        let profile = parent.path().join("profile");
        crate::test_files::create_dir(&profile).expect("profile directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
        let database = profile.join("profile.db");
        let (_sidecar, judged) = open_sidecar(&lock_path(&database)).expect("sidecar");
        verify_directory(&database, judged).expect("control: the same directory");

        crate::key_files::directory::tests::on_unix::move_aside(
            &profile,
            &parent.path().join("profile.old"),
        );
        crate::test_files::create_dir(&profile).expect("a new directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
        let refusal = verify_directory(&database, judged).expect_err("another directory");
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(refusal.to_string(), DIRECTORY_REPLACED);
    }

    /// The same directory that the rules refuse now (opened to others' writes after the lock
    /// was taken) fails the check too: only a directory that is gone passes on an error.
    #[cfg(unix)]
    #[test]
    fn a_profile_directory_opened_to_others_fails_the_check_of_the_lock() {
        let parent = crate::data_dir::private_tempdir().expect("tempdir");
        let profile = parent.path().join("profile");
        crate::test_files::create_dir(&profile).expect("profile directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
        let database = profile.join("profile.db");
        let (_sidecar, judged) = open_sidecar(&lock_path(&database)).expect("sidecar");
        verify_directory(&database, judged).expect("control: the directory as judged");

        crate::data_dir::set_permission_bits(&profile, 0o777).expect("chmod 777");
        let refusal = verify_directory(&database, judged).expect_err("refused now");
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            refusal.to_string(),
            crate::key_files::directory::DIRECTORY_WRITABLE
        );
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
    }

    /// Only a name that is not there passes the sidecar judge on an error; any other error of
    /// the read stays its error, and a name that is no regular file is refused.
    #[test]
    fn the_sidecar_judge_passes_only_a_regular_file_or_a_missing_name() {
        refuse_irregular_sidecar(Ok(true)).expect("a regular file");
        refuse_irregular_sidecar(Err(io::Error::from(io::ErrorKind::NotFound)))
            .expect("not there yet");
        let irregular = refuse_irregular_sidecar(Ok(false)).expect_err("no regular file");
        assert_eq!(irregular.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(irregular.to_string(), SIDECAR_NOT_A_FILE);
        let unread =
            refuse_irregular_sidecar(Err(io::Error::from(io::ErrorKind::PermissionDenied)))
                .expect_err("an error of the read");
        assert_eq!(unread.kind(), io::ErrorKind::PermissionDenied);
    }

    /// F6 through the lock: once the profile directory was replaced, a key-file write, an
    /// exclusive create and a removal are refused, and nothing lands in the new directory.
    #[cfg(unix)]
    #[test]
    fn key_file_writes_after_the_profile_directory_was_replaced_are_refused() {
        use crate::key_files::{SiblingFile, create_new_atomically, remove, write_atomically};
        let parent = crate::data_dir::private_tempdir().expect("tempdir");
        let profile = parent.path().join("profile");
        crate::test_files::create_dir(&profile).expect("profile directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
        let database = profile.join("profile.db");
        let mut lock = ProfileLock::acquire(&database).expect("lock");
        write_atomically(lock.sibling_target(SiblingFile::KeyFile), b"wrap")
            .expect("control: a write in the judged directory");

        crate::key_files::directory::tests::on_unix::move_aside(
            &profile,
            &parent.path().join("profile.old"),
        );
        crate::test_files::create_dir(&profile).expect("a new directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");

        let refused = |result: io::Result<()>| {
            assert_eq!(
                result.expect_err("refused").kind(),
                io::ErrorKind::PermissionDenied
            );
        };
        refused(write_atomically(
            lock.sibling_target(SiblingFile::KeyFile),
            b"wrap",
        ));
        refused(create_new_atomically(
            lock.sibling_target(SiblingFile::Locator(1)),
            b"locator",
        ));
        refused(remove(lock.sibling_target(SiblingFile::KeyFile)));
        assert_eq!(
            std::fs::read_dir(&profile).expect("list").count(),
            0,
            "nothing lands in the new directory"
        );
    }

    /// F6 for the other writers bound to the lock: once the profile directory was replaced, the
    /// four writers of the attempt list and the promotion of the staging database are refused
    /// before anything is read or moved. The staging database planted in the new directory stays
    /// where it is and no database or list appears there; the controls write the list and promote
    /// a staging database in the judged directory first.
    #[cfg(unix)]
    #[test]
    fn attempt_list_writes_and_the_promotion_after_the_profile_directory_was_replaced_are_refused()
    {
        use crate::key_files::{
            RecordAttemptError, RemoveAnywayError, SiblingFile, promote_staging, record_attempt,
            record_superseded_name, remove_attempts_anyway, retire_attempts,
        };
        use crate::keystore::{KeyLocator, PreparedLocator};
        let parent = crate::data_dir::private_tempdir().expect("tempdir");
        let profile = parent.path().join("profile");
        crate::test_files::create_dir(&profile).expect("profile directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
        let database = profile.join("profile.db");
        let mut lock = ProfileLock::acquire(&database).expect("lock");
        let name = || KeyLocator::new(b"name".to_vec());
        drop(
            record_attempt(
                lock.sibling_target(SiblingFile::AttemptList),
                PreparedLocator::for_tests(name()),
            )
            .expect("control: a record in the judged directory"),
        );
        retire_attempts(lock.sibling_target(SiblingFile::AttemptList), &[name()])
            .expect("control: a retire in the judged directory");
        crate::test_files::write(profile.join("profile.db.creating"), b"staged").expect("staging");
        promote_staging(lock.staging_promotion()).expect("control: a promotion");

        crate::key_files::directory::tests::on_unix::move_aside(
            &profile,
            &parent.path().join("profile.old"),
        );
        crate::test_files::create_dir(&profile).expect("a new directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
        let planted = profile.join("profile.db.creating");
        crate::test_files::write(&planted, b"planted").expect("a staging database planted");

        let denied = RecordAttemptError::Io(io::ErrorKind::PermissionDenied);
        let recorded = record_attempt(
            lock.sibling_target(SiblingFile::AttemptList),
            PreparedLocator::for_tests(name()),
        );
        assert_eq!(recorded.map(drop).expect_err("record"), denied);
        let retired = retire_attempts(lock.sibling_target(SiblingFile::AttemptList), &[name()]);
        assert_eq!(
            retired.expect_err("retire").kind(),
            io::ErrorKind::PermissionDenied
        );
        let superseded =
            record_superseded_name(lock.sibling_target(SiblingFile::AttemptList), &name());
        assert_eq!(superseded.expect_err("superseded"), denied);
        let anyway =
            remove_attempts_anyway(lock.sibling_target(SiblingFile::AttemptList), &[name()]);
        assert_eq!(
            anyway.expect_err("remove anyway"),
            RemoveAnywayError::Io(io::ErrorKind::PermissionDenied)
        );
        let promoted = promote_staging(lock.staging_promotion());
        assert_eq!(
            promoted.expect_err("promotion").kind(),
            io::ErrorKind::PermissionDenied
        );

        let mut left: Vec<_> = std::fs::read_dir(&profile)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        left.sort();
        assert_eq!(
            left,
            ["profile.db.creating"],
            "only the planted file is there"
        );
        assert_eq!(std::fs::read(&planted).expect("planted"), b"planted");
    }

    /// The directory check of the lock is public for `pigeon-store`, which asks it before it
    /// opens the database: it answers the identity check of the lock.
    #[cfg(unix)]
    #[test]
    fn the_lock_answers_the_check_of_its_directory() {
        let parent = crate::data_dir::private_tempdir().expect("tempdir");
        let profile = parent.path().join("profile");
        crate::test_files::create_dir(&profile).expect("profile directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
        let lock = ProfileLock::acquire(&profile.join("profile.db")).expect("lock");
        lock.verify_directory()
            .expect("control: the judged directory");

        crate::key_files::directory::tests::on_unix::move_aside(
            &profile,
            &parent.path().join("profile.old"),
        );
        crate::test_files::create_dir(&profile).expect("a new directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");

        let refusal = lock.verify_directory().expect_err("another directory");
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(refusal.to_string(), DIRECTORY_REPLACED);
    }

    /// On a real volume without owners the sidecar is refused and not created;
    /// a sidecar that is already there (a profile copied to the volume) is
    /// refused too; and a sidecar name in a directory that keeps its owners,
    /// linked to a file on the volume, is refused by the answer of the open
    /// file. By hand: `docs/dev.md`, "Native macOS run".
    #[cfg(target_vendor = "apple")]
    #[test]
    #[ignore = "needs a disk image mounted without owners: docs/dev.md, Native macOS run"]
    fn a_real_volume_without_owners_gets_no_lock_sidecar() {
        let volume = crate::key_files::volume::tests::mounted_volume_without_owners();
        let on_the_volume = tempfile::tempdir_in(&volume).expect("a directory on the volume");
        let sidecar = lock_path(&on_the_volume.path().join("profile.db"));
        let is_unsupported = |opened: io::Result<(File, DirectoryIdentity)>| {
            opened.expect_err("no owner-only sidecar").kind() == io::ErrorKind::Unsupported
        };

        assert!(is_unsupported(open_sidecar(&sidecar)));
        assert!(!sidecar.exists(), "the refused open created the sidecar");

        crate::test_files::write(&sidecar, b"").expect("a sidecar that is there");
        assert!(is_unsupported(open_sidecar(&sidecar)));

        let with_owners = tempfile::tempdir().expect("tempdir");
        let linked = lock_path(&with_owners.path().join("profile.db"));
        crate::test_files::symlink(&sidecar, &linked).expect("symlink");
        assert!(
            open_sidecar(&linked).is_err(),
            "a linked sidecar is refused"
        );

        let plain = lock_path(&with_owners.path().join("other.db"));
        drop(open_sidecar(&plain).expect("the control: a volume that keeps its owners"));
    }
}
