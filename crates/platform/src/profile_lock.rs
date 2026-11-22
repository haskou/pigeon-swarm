// SPDX-License-Identifier: AGPL-3.0-only
//! The single-open lock of a profile file (card PS-730, review SL-PS730).
//!
//! A profile keeps exactly one linking state (rule A1 of ADR 0025 section
//! 2.8.4), and that state lives in memory in the `Profile` object that opened
//! the database. A second `Profile` on the same database, in this process or in
//! another one (the desktop client and `pigeon receive` on one profile), would
//! hold a second, empty linking state, so a message meant for the temporary
//! identity of a linking in progress would reach the normal handler there. The
//! lock closes that door at the file: while one handle holds it, no other open
//! of the profile succeeds.
//!
//! The lock is an advisory whole-file lock (`flock` on unix, `LockFileEx` on
//! Windows, through [`File::try_lock`]) on the sidecar `<db>.lock`. It is taken
//! per open file description, so it refuses a second open in the same process
//! as well as one in another process. The operating system releases it when the
//! handle is dropped or the process ends, however it ends; a crash leaves the
//! sidecar file behind, which is harmless because a file without a holder is
//! not locked. The sidecar is never deleted (deleting it would let two openers
//! lock two different files of the same name) and holds no data.
//!
//! Platforms without file locks (the browser) report [`LockError::Io`]; the
//! web profile has its own storage port.
//!
//! A native target the rule of [`crate::target_gate`] does not admit (every
//! one but Linux) gets [`LockError::TargetRefused`] before the path is looked
//! at, before the sidecar is created and before any lock is tried: no profile
//! is opened or created there. The sidecar itself is made owner-only on unix,
//! and its restriction answers `Unsupported` elsewhere, which the lock
//! propagates.
//!
//! The lock also answers which database it is the lock of
//! ([`ProfileLock::is_lock_of`], card PS-862, holder decision SL-PS842H): the
//! store's key-file rewrites take the lock as `&mut ProfileLock` and refuse
//! the lock of another database, so holding some lock is not enough to change
//! the key files of a profile the caller did not open.
//!
//! The lock is also the only source of a key-file target (card PS-865, holder
//! decision SL-HOLD865): `pigeon_platform::key_files::KeyFileTarget` is minted
//! from `&mut ProfileLock` and names a file beside the canonical database the
//! lock was taken for, so every mutation of a key file, a locator or the
//! database file itself needs the lock of that very database.

use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

use crate::target_gate::{self, ClearedTarget, TargetRefused};

pub(crate) mod reserved_names;

/// Suffix of the sidecar file that carries the lock, appended to the database
/// path. A key-file target never names it (`key_files::KeyFileTarget`).
pub(crate) const LOCK_SUFFIX: &str = ".lock";

/// Why the lock of a profile file could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another handle, in this process or another one, holds the lock.
    #[error("the profile file is already open")]
    AlreadyHeld,
    /// The sidecar file could not be created, or the system has no file locks.
    #[error("the lock file of the profile could not be used: {0}")]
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
/// held (SL-PS842H, "forged lock"). The database it was taken for is kept
/// private, with no getter, and is not printed by `Debug`: it is only ever
/// compared ([`ProfileLock::is_lock_of`]).
pub struct ProfileLock {
    /// Kept only so the lock lives as long as the handle does.
    _file: File,
    /// The canonical path of the database the lock was taken for, as
    /// [`canonical_database_path`] returned it at acquire.
    canonical_database: PathBuf,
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

/// The canonical path of the database at `database_path`, from which the
/// sidecar of the lock and the names of the key files are derived (card
/// PS-865, finding E11: one base for the lock, the key-file targets and every
/// reader of the key files, so two spellings of one database read and write
/// the same key file).
///
/// Two spellings of one database through a symlink (a linked database file, or
/// a database in a linked directory) would otherwise get two sidecars, and so
/// two locks, and a second open would slip past the single-open rule of ADR
/// 0025 section 2.8.4 (SL-PS730 r3 INFO, user decision 2026-10-30). The whole
/// path is resolved when the database is there; while it is not yet created
/// only the directory is resolved, since the file itself cannot be.
///
/// A path without a file name is refused before either probe: there is no
/// sidecar to name beside it, and the answer must not depend on what the
/// directory it names would allow.
///
/// A dangling symlink is refused too (card PS-865): resolving only its
/// directory would name the key files after the link while the database
/// lands on the link's target, so the next open, which resolves the whole
/// path, would find no key file. A profile can never be created through such
/// a link anyway: the exclusive create of the database refuses a symlink.
///
/// The database file name is held to the rule of module `reserved_names`
/// (review SL-PS865 item 1, criterion 7b of card PS-865): printable ASCII
/// without `< > : " / \ | ? * ~`, no trailing `.` or space, no DOS device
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
    /// its owner, or when the system has no file locks.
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
        let file = open_sidecar(&lock_path(&canonical)).map_err(LockError::Io)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                _file: file,
                canonical_database: canonical,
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
    /// Fails closed (SL-PS842H): a path that cannot be canonicalized (a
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
}

/// Opens the sidecar for writing without truncating it, owner-only; refused
/// before the open where the owner-only restriction is not supported.
fn open_sidecar(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    restrict_to_owner(&mut options)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one opener of the lock sidecar: created owner-only, never truncated"
    )]
    let opened = options.open(path);
    opened
}

/// Makes the sidecar created by `options` owner-only (mode 0600).
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "one fallible signature on every platform: off unix the restriction is `Unsupported`"
)]
fn restrict_to_owner(options: &mut OpenOptions) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
    Ok(())
}

// Off unix nothing restricts the sidecar to its owner yet: the restriction
// answers `Unsupported` (module `key_files::off_unix`), and `open_sidecar`
// propagates it before the open.
#[cfg(not(unix))]
use crate::key_files::off_unix::restrict_sidecar as restrict_to_owner;

#[cfg(test)]
mod target_tests;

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
}
