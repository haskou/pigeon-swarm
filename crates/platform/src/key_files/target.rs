// SPDX-License-Identifier: AGPL-3.0-only
//! The lock-bound target of a key-file mutation (card PS-865, holder decision
//! SL-HOLD865, findings E1 and E2; criterion 7 of the re-scope SL-RESCOPE865).
//!
//! Replacing, creating or removing `<db>.rootkey`, a `<db>.locator-<kk>` or
//! the database file itself destroys or strands the keys of a profile when it
//! happens under another process that has the profile open. So the mutators of
//! this module ([`super::write_atomically`], [`super::create_new_atomically`],
//! [`super::remove`]) take no path: they take a [`KeyFileTarget`], and a target
//! is minted only from `&mut ProfileLock`:
//!
//! - [`ProfileLock::database_target`] names the database file;
//! - [`ProfileLock::sibling_target`] names `<db><suffix>` for one
//!   [`SiblingFile`], a closed set: no caller passes a suffix of its own.
//!
//! The suffix is closed because an open one escapes the lock (review SL-PS865
//! r2 A): with the lock of `<dir>/profile`, a suffix `x.rootkey` would name
//! `<dir>/profilex.rootkey`, the live key file of another profile whose lock
//! is held elsewhere. The eight forms of [`SiblingFile`] and the database
//! name rule of `profile_lock::reserved_names` together keep every name a
//! target can take apart from every file of every other profile (collision
//! table of SL-RESCOPE865 note 3; pinned by the closure test of
//! `reserved_names`).
//!
//! The path is derived from the canonical database path the lock was taken
//! for (finding E11), never from a spelling the caller passes, and it is never
//! handed out: no getter, `AsRef<Path>`, `Deref` or `Display`, and `Debug`
//! shows the role only. The target is neither `Clone` nor `Copy` nor
//! `Default`, its fields are private, and it holds the exclusive borrow of
//! the lock, so the lock cannot be dropped while a target of it lives, and a
//! rewrite mints its targets one after the other. A test double tells targets
//! apart by [`KeyFileTarget::role`].
//!
//! The attempt list `<db>.t1-attempts` (ADR 0008 section 2.10) is written only by
//! the four writers of module `attempt_list`: a target of it is refused by
//! [`KeyFileTarget::into_path`], the one place a target becomes a path for the
//! raw mutators, and reaches its writers through
//! [`KeyFileTarget::into_attempt_list`] alone.

use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::profile_lock::ProfileLock;

/// The file a mutation of a key file may change, bound to the held lock of its
/// database (see the module documentation). Consumed by the mutator it is
/// given to.
pub struct KeyFileTarget<'lock> {
    /// The exclusive borrow of the lock the target was minted from: the lock
    /// outlives the target, and no second target of it exists at once.
    _lock: &'lock mut ProfileLock,
    /// `<canonical db>` or `<canonical db><suffix>`.
    path: PathBuf,
    /// Which file of the profile `path` is.
    role: TargetRole,
}

/// A file beside the database of a profile that a [`KeyFileTarget`] may name:
/// the closed set of every such file the store and the SDK change (criterion
/// 7a of card PS-865). There is no form for the lock sidecar `<db>.lock`: it
/// is never removed or rewritten, because two openers would then lock two
/// different files of one name (`profile_lock` module documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiblingFile {
    /// The key file, `<db>.rootkey` (ADR 0008 section 2.10).
    KeyFile,
    /// The locator of a factor kind, `<db>.locator-<kk>`, the kind as two
    /// lowercase hex digits.
    Locator(u8),
    /// The `SQLite` write-ahead log, `<db>-wal`.
    Wal,
    /// The `SQLite` shared-memory index, `<db>-shm`.
    Shm,
    /// The `SQLite` rollback journal, `<db>-journal`.
    Journal,
    /// The staging database of an activation, `<db>.creating`.
    Staging,
    /// The rollback journal of the staging database, `<db>.creating-journal`.
    StagingJournal,
    /// The durable list of T1 set-up attempts, `<db>.t1-attempts` (ADR 0008
    /// section 2.10): written only by the four writers of
    /// `pigeon_platform::key_files`: `record_attempt`, `retire_attempts`,
    /// `record_superseded_name` and `remove_attempts_anyway`.
    AttemptList,
}

impl SiblingFile {
    /// The suffix this file appends to the database path, exactly one of
    /// `.rootkey`, `.locator-<kk>` (lowercase hex), `-wal`, `-shm`,
    /// `-journal`, `.creating`, `.creating-journal` and `.t1-attempts`.
    #[must_use]
    pub fn suffix(self) -> String {
        match self {
            Self::KeyFile => ".rootkey".to_owned(),
            Self::Locator(kind) => format!(".locator-{kind:02x}"),
            Self::Wal => "-wal".to_owned(),
            Self::Shm => "-shm".to_owned(),
            Self::Journal => "-journal".to_owned(),
            Self::Staging => ".creating".to_owned(),
            Self::StagingJournal => ".creating-journal".to_owned(),
            Self::AttemptList => ".t1-attempts".to_owned(),
        }
    }
}

/// Which file of the profile a [`KeyFileTarget`] names, without its path: what
/// a test double needs to fail or pause one step of a rewrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetRole {
    /// The database file itself.
    Database,
    /// A file beside it.
    Sibling(SiblingFile),
}

impl<'lock> KeyFileTarget<'lock> {
    /// Which file this target names.
    #[must_use]
    pub fn role(&self) -> TargetRole {
        self.role
    }

    /// The path the raw mutators of this crate act on, taken as the target is
    /// consumed: a target serves one mutation. Crate-private: no other crate
    /// turns a target back into a path.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for the attempt list, which only its own
    /// writers change (module `attempt_list`); nothing is touched.
    pub(crate) fn into_path(self) -> io::Result<PathBuf> {
        if self.role == TargetRole::Sibling(SiblingFile::AttemptList) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the attempt list has its own writers",
            ));
        }
        Ok(self.path)
    }

    /// The held lock and the path of an attempt-list target, for the two writers
    /// of module `attempt_list`: the lock moves into the attempt the write mints,
    /// so the attempt holds the very lock its list was written under. `None` for
    /// a target of any other file.
    pub(super) fn into_attempt_list(self) -> Option<(&'lock mut ProfileLock, PathBuf)> {
        // The field keeps its leading underscore (no other code of a target
        // reads it, and the sdk probe `key_file_target_made_by_hand` names it);
        // the pattern renames it here.
        let Self {
            _lock: lock,
            path,
            role,
        } = self;
        (role == TargetRole::Sibling(SiblingFile::AttemptList)).then_some((lock, path))
    }

    /// The path, for the tests of this module.
    #[cfg(test)]
    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

/// Shows the role only, never the path (the path names the profile).
impl fmt::Debug for KeyFileTarget<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyFileTarget")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl ProfileLock {
    /// The target of the database file this lock was taken for: what the
    /// removal of a whole profile removes first (holder decision SL-HOLD865,
    /// correction C2).
    #[must_use]
    pub fn database_target(&mut self) -> KeyFileTarget<'_> {
        let path = self.canonical_database().to_path_buf();
        KeyFileTarget {
            _lock: self,
            path,
            role: TargetRole::Database,
        }
    }

    /// The target of `file` beside the database this lock was taken for.
    #[must_use]
    pub fn sibling_target(&mut self, file: SiblingFile) -> KeyFileTarget<'_> {
        let mut name = self.canonical_database().as_os_str().to_owned();
        name.push(file.suffix());
        KeyFileTarget {
            _lock: self,
            path: PathBuf::from(name),
            role: TargetRole::Sibling(file),
        }
    }
}

/// The successor of `file` in a walk over every [`SiblingFile`], all 256
/// locator kinds included. Wildcard-free: a new form of `SiblingFile` does not
/// compile here until the walk names it (criterion 7c of card PS-865).
#[cfg(test)]
fn next_sibling_file(file: Option<SiblingFile>) -> Option<SiblingFile> {
    match file {
        None => Some(SiblingFile::KeyFile),
        Some(SiblingFile::KeyFile) => Some(SiblingFile::Locator(0)),
        Some(SiblingFile::Locator(kind)) => Some(
            kind.checked_add(1)
                .map_or(SiblingFile::Wal, SiblingFile::Locator),
        ),
        Some(SiblingFile::Wal) => Some(SiblingFile::Shm),
        Some(SiblingFile::Shm) => Some(SiblingFile::Journal),
        Some(SiblingFile::Journal) => Some(SiblingFile::Staging),
        Some(SiblingFile::Staging) => Some(SiblingFile::StagingJournal),
        Some(SiblingFile::StagingJournal) => Some(SiblingFile::AttemptList),
        Some(SiblingFile::AttemptList) => None,
    }
}

/// Every [`SiblingFile`], for the tests of this crate.
#[cfg(test)]
pub(crate) fn every_sibling_file() -> Vec<SiblingFile> {
    std::iter::successors(next_sibling_file(None), |file| {
        next_sibling_file(Some(*file))
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database_in(directory: &tempfile::TempDir) -> PathBuf {
        directory.path().join("profile.db")
    }

    #[test]
    fn every_sibling_file_renders_exactly_its_suffix() {
        for (file, suffix) in [
            (SiblingFile::KeyFile, ".rootkey"),
            (SiblingFile::Locator(0x01), ".locator-01"),
            (SiblingFile::Locator(0x10), ".locator-10"),
            (SiblingFile::Locator(0xab), ".locator-ab"),
            (SiblingFile::Locator(0xff), ".locator-ff"),
            (SiblingFile::Wal, "-wal"),
            (SiblingFile::Shm, "-shm"),
            (SiblingFile::Journal, "-journal"),
            (SiblingFile::Staging, ".creating"),
            (SiblingFile::StagingJournal, ".creating-journal"),
            (SiblingFile::AttemptList, ".t1-attempts"),
        ] {
            assert_eq!(file.suffix(), suffix, "{file:?}");
        }
    }

    #[test]
    fn a_sibling_target_names_the_suffix_beside_the_canonical_database() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        let canonical = std::fs::canonicalize(directory.path())
            .expect("canonical directory")
            .join("profile.db.rootkey");

        let target = lock.sibling_target(SiblingFile::KeyFile);

        assert_eq!(target.path(), canonical);
        assert_eq!(target.role(), TargetRole::Sibling(SiblingFile::KeyFile));
    }

    #[test]
    fn the_database_target_names_the_canonical_database() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        let canonical = std::fs::canonicalize(directory.path())
            .expect("canonical directory")
            .join("profile.db");

        let target = lock.database_target();

        assert_eq!(target.path(), canonical);
        assert_eq!(target.role(), TargetRole::Database);
    }

    #[cfg(unix)]
    #[test]
    fn a_target_minted_through_a_symlinked_file_names_the_files_of_its_target() {
        let directory = tempfile::tempdir().expect("tempdir");
        crate::test_files::write(database_in(&directory), b"").expect("database file");
        crate::test_files::symlink("profile.db", directory.path().join("link.db"))
            .expect("symlink");
        let mut lock = ProfileLock::acquire(&directory.path().join("link.db")).expect("lock");
        let canonical = std::fs::canonicalize(database_in(&directory)).expect("canonical");

        let target = lock.sibling_target(SiblingFile::KeyFile);

        assert_eq!(
            target.path().file_name(),
            Some(std::ffi::OsStr::new("profile.db.rootkey"))
        );
        let directory_of_the_target = canonical.parent();
        assert_eq!(target.path().parent(), directory_of_the_target);
    }

    #[test]
    fn the_debug_form_of_a_target_shows_its_role_and_not_its_path() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        let target = lock.sibling_target(SiblingFile::KeyFile);

        let shown = format!("{target:?}");

        assert!(shown.contains("KeyFile"), "{shown}");
        assert!(!shown.contains("profile.db"), "{shown}");
        assert!(
            !shown.contains(&*directory.path().to_string_lossy()),
            "{shown}"
        );
    }
}
