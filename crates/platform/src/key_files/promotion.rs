// SPDX-License-Identifier: AGPL-3.0-only
//! The promotion of the staging database onto the database path: the last write of the creation of
//! a profile and of the activation of a new device.
//!
//! **The target.** A [`StagingPromotion`] names the pair `<db>.creating` and `<db>`, both derived
//! from the canonical database path of the lock it is minted from
//! ([`ProfileLock::staging_promotion`], `&mut self`), never from a spelling the caller passes. It
//! is not a `KeyFileTarget` role: passing a key-file target where a promotion is expected does not
//! compile. It has private fields, no getter, `AsRef<Path>`, `Deref`, `Display` or `Clone`, a
//! `Debug` that shows no path, and it holds the exclusive borrow of the lock.
//!
//! **The barrier (unix).** [`promote_staging`] makes the rename durable before it reports success,
//! in this order: the staging name is looked at (a regular file only, a link is not followed), then
//! the move commit of the one barrier of the crate (module `barrier`): the staging file is synced,
//! it is renamed onto the database path, and the directory is synced. Every failure is returned,
//! and none removes the staging file. The reasons, and Windows: ADR 0008 section 2.10.

use std::fmt;
use std::io;
#[cfg(any(unix, windows))]
use std::path::Path;
use std::path::PathBuf;

use super::SiblingFile;
#[cfg(unix)]
use super::barrier::{BarrierSteps, SystemBarrier, move_through};
use crate::profile_lock::ProfileLock;

/// The rename of the staging database of a profile onto its database path,
/// bound to the held lock of that database (see the module documentation).
/// Consumed by [`promote_staging`].
pub struct StagingPromotion<'lock> {
    /// The exclusive borrow of the lock the promotion was minted from.
    _lock: &'lock mut ProfileLock,
    /// `<canonical db>.creating`.
    staging: PathBuf,
    /// `<canonical db>`.
    database: PathBuf,
}

impl StagingPromotion<'_> {
    /// The staging path and the database path, taken as the promotion is
    /// consumed. Crate-private: no other crate turns a promotion back into
    /// paths.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::PermissionDenied`] when the profile directory is no
    /// longer the one the lock judged, or is refused now
    /// (`ProfileLock::verify_directory`): nothing is looked at or renamed.
    pub(crate) fn into_paths(self) -> io::Result<(PathBuf, PathBuf)> {
        // The field keeps its leading underscore (no other code of a promotion
        // reads it); the pattern renames it here.
        let Self {
            _lock: lock,
            staging,
            database,
        } = self;
        // No staging database moves into a directory put in the place of the
        // one the lock judged (`key_files/directory.rs`).
        lock.verify_directory()?;
        Ok((staging, database))
    }
}

/// Shows no path (the paths name the profile).
impl fmt::Debug for StagingPromotion<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StagingPromotion")
            .finish_non_exhaustive()
    }
}

impl ProfileLock {
    /// The promotion of the staging database `<db>.creating` of the database
    /// this lock was taken for onto `<db>`.
    #[must_use]
    pub fn staging_promotion(&mut self) -> StagingPromotion<'_> {
        let database = self.canonical_database().to_path_buf();
        let mut staging = database.as_os_str().to_owned();
        staging.push(SiblingFile::Staging.suffix());
        StagingPromotion {
            _lock: self,
            staging: PathBuf::from(staging),
            database,
        }
    }
}

/// Renames the staging database of `promotion` onto its database path and
/// makes the rename durable before it returns (see the module documentation
/// for the steps on each platform).
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] when the profile directory is no longer
/// the one the lock judged, before anything is looked at;
/// [`io::ErrorKind::NotFound`] when no staging file is there and
/// [`io::ErrorKind::InvalidInput`] when the staging name holds anything but a
/// regular file, with nothing renamed; the error of the sync of the staging
/// file or of the rename, with nothing renamed; the error of the sync of the
/// directory (unix) or of the last flush (Windows) after the rename: the
/// database is then at its path, but its durability is not proven.
/// [`io::ErrorKind::AlreadyExists`] on Windows when a database file is there.
/// No error names a path.
pub fn promote_staging(promotion: StagingPromotion<'_>) -> io::Result<()> {
    let (staging, database) = promotion.into_paths()?;
    promote(&staging, &database)
}

#[cfg(unix)]
fn promote(staging: &Path, database: &Path) -> io::Result<()> {
    promote_through(&SystemBarrier, staging, database)
}

#[cfg(windows)]
fn promote(staging: &Path, database: &Path) -> io::Result<()> {
    look_at_staging(staging)?;
    pigeon_win32::rename::durable_rename(
        staging,
        database,
        pigeon_win32::rename::DestinationPolicy::CreateOnly,
    )
}

#[cfg(not(any(unix, windows)))]
fn promote(_staging: &std::path::Path, _database: &std::path::Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "this platform has no staging promotion",
    ))
}

/// The first step on every platform: a regular file at the staging name, by
/// its own entry (a link is not followed).
#[cfg(any(unix, windows))]
fn look_at_staging(staging: &Path) -> io::Result<()> {
    if std::fs::symlink_metadata(staging)?.file_type().is_file() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the staging database is not a regular file",
        ))
    }
}

/// The steps of a promotion on unix: the look at the staging name, then the
/// steps of the barrier. A seam so the unit tests can see their order and fail
/// each one; [`SystemBarrier`] is the one product implementation.
#[cfg(unix)]
trait Steps: BarrierSteps {
    /// [`look_at_staging`].
    fn look_at_staging(&self, staging: &Path) -> io::Result<()>;
}

/// The look on the real file system; the other steps are the barrier's.
#[cfg(unix)]
impl Steps for SystemBarrier {
    fn look_at_staging(&self, staging: &Path) -> io::Result<()> {
        look_at_staging(staging)
    }
}

/// The unix promotion: look, then the move commit of the barrier (sync the
/// file, rename, sync the directory); the first failure stops it and is
/// returned, and the staging file stays where it was.
#[cfg(unix)]
fn promote_through(steps: &impl Steps, staging: &Path, database: &Path) -> io::Result<()> {
    steps.look_at_staging(staging)?;
    move_through(steps, staging, database)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use crate::key_files::create_new_private;
    #[cfg(unix)]
    use crate::key_files::every_sibling_file;

    /// A database `profile.db` in `directory`, and its lock.
    fn lock_in(directory: &tempfile::TempDir) -> ProfileLock {
        ProfileLock::acquire(&directory.path().join("profile.db")).expect("lock")
    }

    /// `<canonical directory>/<name>`.
    #[cfg(unix)]
    fn canonical(directory: &tempfile::TempDir, name: &str) -> PathBuf {
        fs::canonicalize(directory.path())
            .expect("canonical directory")
            .join(name)
    }

    /// A staging file of `bytes`, owner-only, as the store creates it.
    #[cfg(any(unix, windows))]
    fn plant_staging(path: &Path, bytes: &[u8]) {
        use std::io::Write as _;
        let mut file = create_new_private(path).expect("staging file");
        file.write_all(bytes).expect("staging bytes");
    }

    #[test]
    fn the_debug_form_of_a_promotion_shows_no_path() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut lock = lock_in(&directory);

        let shown = format!("{:?}", lock.staging_promotion());

        assert!(shown.contains("StagingPromotion"), "{shown}");
        assert!(!shown.contains("profile.db"), "{shown}");
        assert!(
            !shown.contains(&*directory.path().to_string_lossy()),
            "{shown}"
        );
    }

    /// A step of the unix barrier, as the spy records it.
    #[cfg(unix)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Step {
        Look,
        SyncFile,
        Rename,
        HardLink,
        RemoveFile,
        SyncDirectory,
    }

    /// The kind every failing step of the spy returns: one no real step of
    /// these tests returns, so a kind that passes through is the spy's.
    #[cfg(unix)]
    const FAILURE: io::ErrorKind = io::ErrorKind::StorageFull;

    /// Records every step with its paths and fails the one it is told to;
    /// touches no file.
    #[cfg(unix)]
    struct Spy {
        failing: Option<Step>,
        seen: std::cell::RefCell<Vec<(Step, Vec<PathBuf>)>>,
    }

    #[cfg(unix)]
    impl Spy {
        fn failing_at(failing: Option<Step>) -> Self {
            Self {
                failing,
                seen: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn record(&self, step: Step, paths: &[&Path]) -> io::Result<()> {
            let paths = paths.iter().map(|path| path.to_path_buf()).collect();
            self.seen.borrow_mut().push((step, paths));
            if self.failing == Some(step) {
                Err(io::Error::from(FAILURE))
            } else {
                Ok(())
            }
        }

        fn steps(&self) -> Vec<Step> {
            self.seen.borrow().iter().map(|(step, _)| *step).collect()
        }
    }

    #[cfg(unix)]
    impl Steps for Spy {
        fn look_at_staging(&self, staging: &Path) -> io::Result<()> {
            self.record(Step::Look, &[staging])
        }
    }

    /// Every step is recorded, also the two a promotion never takes, so an
    /// exact list of steps fails on either.
    #[cfg(unix)]
    impl BarrierSteps for Spy {
        fn sync_file(&self, path: &Path) -> io::Result<()> {
            self.record(Step::SyncFile, &[path])
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.record(Step::Rename, &[from, to])
        }

        fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.record(Step::HardLink, &[from, to])
        }

        fn remove_file(&self, path: &Path) -> io::Result<()> {
            self.record(Step::RemoveFile, &[path])
        }

        fn sync_directory(&self, database: &Path) -> io::Result<()> {
            self.record(Step::SyncDirectory, &[database])
        }
    }

    /// The barrier of a promotion minted in `directory`, through `spy`.
    #[cfg(unix)]
    fn promote_with_spy(directory: &tempfile::TempDir, spy: &Spy) -> io::Result<()> {
        let mut lock = lock_in(directory);
        let (staging, database) = lock
            .staging_promotion()
            .into_paths()
            .expect("the directory the lock judged");
        promote_through(spy, &staging, &database)
    }

    #[cfg(unix)]
    #[test]
    fn a_promotion_syncs_the_staging_file_then_renames_then_syncs_the_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let spy = Spy::failing_at(None);

        promote_with_spy(&directory, &spy).expect("promoted");

        let staging = canonical(&directory, "profile.db.creating");
        let database = canonical(&directory, "profile.db");
        assert_eq!(
            *spy.seen.borrow(),
            vec![
                (Step::Look, vec![staging.clone()]),
                (Step::SyncFile, vec![staging.clone()]),
                (Step::Rename, vec![staging, database.clone()]),
                (Step::SyncDirectory, vec![database]),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_sync_that_fails_renames_nothing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let spy = Spy::failing_at(Some(Step::SyncFile));

        let error = promote_with_spy(&directory, &spy).expect_err("the sync failed");

        assert_eq!(error.kind(), FAILURE);
        assert_eq!(spy.steps(), [Step::Look, Step::SyncFile]);
    }

    #[cfg(unix)]
    #[test]
    fn a_rename_that_fails_syncs_no_directory_and_returns_its_error() {
        let directory = tempfile::tempdir().expect("tempdir");
        let spy = Spy::failing_at(Some(Step::Rename));

        let error = promote_with_spy(&directory, &spy).expect_err("the rename failed");

        assert_eq!(error.kind(), FAILURE);
        assert_eq!(spy.steps(), [Step::Look, Step::SyncFile, Step::Rename]);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_sync_that_fails_after_the_rename_is_an_error() {
        let directory = tempfile::tempdir().expect("tempdir");
        let spy = Spy::failing_at(Some(Step::SyncDirectory));

        let error = promote_with_spy(&directory, &spy).expect_err("the sync failed");

        assert_eq!(error.kind(), FAILURE);
        assert_eq!(
            spy.steps(),
            [
                Step::Look,
                Step::SyncFile,
                Step::Rename,
                Step::SyncDirectory
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_promotion_moves_the_staging_file_onto_the_database_and_leaves_no_staging_name() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let staging = directory.path().join("profile.db.creating");
        let database = directory.path().join("profile.db");
        plant_staging(&staging, b"the staged database");
        let mut lock = lock_in(&directory);

        promote_staging(lock.staging_promotion()).expect("promoted");

        assert_eq!(
            fs::read(&database).expect("database"),
            b"the staged database"
        );
        assert!(fs::symlink_metadata(&staging).is_err());
        let mode = fs::metadata(&database)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// The error of a promotion that must refuse what is at the staging name:
    /// that entry stays as it is and no database appears.
    #[cfg(unix)]
    fn refused_promotion(directory: &tempfile::TempDir) -> io::Error {
        let mut lock = lock_in(directory);
        let error = promote_staging(lock.staging_promotion()).expect_err("refused");
        assert!(fs::symlink_metadata(directory.path().join("profile.db")).is_err());
        error
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_at_the_staging_name_is_refused_and_stays() {
        let directory = tempfile::tempdir().expect("tempdir");
        let staging = directory.path().join("profile.db.creating");
        crate::test_files::create_dir(&staging).expect("directory at the staging name");

        let error = refused_promotion(&directory);

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(fs::symlink_metadata(&staging).expect("stays").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_staging_name_is_refused_and_stays() {
        let directory = tempfile::tempdir().expect("tempdir");
        let staging = directory.path().join("profile.db.creating");
        crate::test_files::write(directory.path().join("elsewhere"), b"not a staging file")
            .expect("file");
        crate::test_files::symlink("elsewhere", &staging).expect("symlink");

        let error = refused_promotion(&directory);

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            fs::symlink_metadata(&staging)
                .expect("stays")
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_staging_file_is_not_found_and_no_database_appears() {
        let directory = tempfile::tempdir().expect("tempdir");

        let error = refused_promotion(&directory);

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    /// `/dev/null` takes no `fsync` on Linux (`EINVAL`): a step that drops the
    /// sync would return `Ok` here.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_sync_reports_the_failure_of_the_system_call() {
        let directory = tempfile::tempdir().expect("tempdir");
        let regular = directory.path().join("regular");
        crate::test_files::write(&regular, b"x").expect("file");

        let error = SystemBarrier
            .sync_file(Path::new("/dev/null"))
            .expect_err("no fsync on /dev/null");

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        SystemBarrier
            .sync_file(&regular)
            .expect("a regular file syncs");
    }

    /// `/proc` takes no `fsync` on Linux (`EINVAL`): the directory of `/proc/x`
    /// is `/proc`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_sync_reports_the_failure_of_the_system_call() {
        let directory = tempfile::tempdir().expect("tempdir");

        let error = SystemBarrier
            .sync_directory(Path::new("/proc/x"))
            .expect_err("no fsync on /proc");

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        SystemBarrier
            .sync_directory(&directory.path().join("x"))
            .expect("a temporary directory syncs");
    }

    /// `/dev/null` takes no full flush on macOS (`ENODEV`; the standard library
    /// syncs with `fcntl(F_FULLFSYNC)` there): a step that drops the sync would
    /// return `Ok` here. The code is asserted, not the kind: the standard
    /// library of the pinned toolchain has no kind for it.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_file_sync_reports_the_failure_of_the_system_call_on_macos() {
        let directory = tempfile::tempdir().expect("tempdir");
        let regular = directory.path().join("regular");
        crate::test_files::write(&regular, b"x").expect("file");

        let error = SystemBarrier
            .sync_file(Path::new("/dev/null"))
            .expect_err("no full flush on /dev/null");

        assert_eq!(
            error.raw_os_error(),
            Some(rustix::io::Errno::NODEV.raw_os_error()),
            "{error:?}"
        );
        SystemBarrier
            .sync_file(&regular)
            .expect("a regular file syncs");
    }

    /// `/dev` takes no full flush on macOS (`ENOTSUP`): the directory of
    /// `/dev/x` is `/dev`.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_directory_sync_reports_the_failure_of_the_system_call_on_macos() {
        let directory = tempfile::tempdir().expect("tempdir");

        let error = SystemBarrier
            .sync_directory(Path::new("/dev/x"))
            .expect_err("no full flush on /dev");

        assert_eq!(
            error.raw_os_error(),
            Some(rustix::io::Errno::NOTSUP.raw_os_error()),
            "{error:?}"
        );
        SystemBarrier
            .sync_directory(&directory.path().join("x"))
            .expect("a temporary directory syncs");
    }

    #[cfg(unix)]
    #[test]
    fn a_promotion_minted_through_a_linked_directory_moves_the_files_of_the_canonical_database() {
        let directory = tempfile::tempdir().expect("tempdir");
        let real = directory.path().join("real");
        crate::test_files::create_dir(&real).expect("real directory");
        crate::test_files::symlink("real", directory.path().join("linked")).expect("symlink");
        plant_staging(&real.join("profile.db.creating"), b"staged");
        let mut lock =
            ProfileLock::acquire(&directory.path().join("linked/profile.db")).expect("lock");

        promote_staging(lock.staging_promotion()).expect("promoted");

        assert_eq!(
            fs::read(real.join("profile.db")).expect("database"),
            b"staged"
        );
        assert!(fs::symlink_metadata(real.join("profile.db.creating")).is_err());
    }

    /// Every name of a profile `<dir>/profilex`: the database, the lock
    /// sidecar, every sibling file, and each with `.tmp` and `.tmp-7`.
    #[cfg(unix)]
    fn populate_profilex(directory: &Path) {
        let mut tails = vec![String::new(), ".lock".to_owned()];
        tails.extend(every_sibling_file().into_iter().map(SiblingFile::suffix));
        for tail in tails {
            for temporary in ["", ".tmp", ".tmp-7"] {
                let name = format!("profilex{tail}{temporary}");
                crate::test_files::write(directory.join(name), b"victim").expect("victim file");
            }
        }
    }

    /// The names and bytes of every `profilex` file in `directory`.
    #[cfg(unix)]
    fn listing_of_profilex(directory: &Path) -> Vec<(String, Vec<u8>)> {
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

    /// As `every_target_of_one_profile_leaves_a_populated_neighbour_untouched`
    /// of the parent module: the promotion of `<dir>/profile` renames its own
    /// pair and leaves every file of `<dir>/profilex` as it was.
    #[cfg(unix)]
    #[test]
    fn a_promotion_leaves_a_populated_neighbour_untouched() {
        let directory = tempfile::tempdir().expect("tempdir");
        populate_profilex(directory.path());
        let before = listing_of_profilex(directory.path());
        plant_staging(&directory.path().join("profile.creating"), b"mine");
        let mut lock = ProfileLock::acquire(&directory.path().join("profile")).expect("lock");

        promote_staging(lock.staging_promotion()).expect("promoted");

        assert_eq!(listing_of_profilex(directory.path()), before);
        assert_eq!(
            fs::read(directory.path().join("profile")).expect("database"),
            b"mine"
        );
    }

    /// Windows half: built here, not run on Linux. The
    /// rename is `CreateOnly`, so a database that is there stays.
    #[cfg(windows)]
    #[test]
    fn a_promotion_never_replaces_a_database() {
        let directory = tempfile::tempdir().expect("tempdir");
        let staging = directory.path().join("profile.db.creating");
        let database = directory.path().join("profile.db");
        plant_staging(&staging, b"staged");
        crate::test_files::write(&database, b"the live database").expect("database");
        let mut lock = lock_in(&directory);

        let error = promote_staging(lock.staging_promotion()).expect_err("never replaced");

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&staging).expect("staging"), b"staged");
        assert_eq!(fs::read(&database).expect("database"), b"the live database");
    }
}
