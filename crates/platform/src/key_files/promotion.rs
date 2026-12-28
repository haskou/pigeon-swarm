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
//! the move commit of the one barrier (`pigeon_fsio::barrier::move_onto`): the staging file is
//! synced, it is renamed onto the database path, and the directory is synced. Every failure is
//! returned, and none removes the staging file. The reasons, and Windows: ADR 0008 section 2.10.

use std::fmt;
use std::io;
#[cfg(any(unix, windows))]
use std::path::Path;
use std::path::PathBuf;

use super::SiblingFile;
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
    pub(crate) fn into_paths(self) -> (PathBuf, PathBuf) {
        (self.staging, self.database)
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
/// [`io::ErrorKind::NotFound`] when no staging file is there and
/// [`io::ErrorKind::InvalidInput`] when the staging name holds anything but a
/// regular file, with nothing renamed; the error of the sync of the staging
/// file or of the rename, with nothing renamed; the error of the sync of the
/// directory (unix) or of the last flush (Windows) after the rename: the
/// database is then at its path, but its durability is not proven.
/// [`io::ErrorKind::AlreadyExists`] on Windows when a database file is there.
/// No error names a path.
pub fn promote_staging(promotion: StagingPromotion<'_>) -> io::Result<()> {
    let (staging, database) = promotion.into_paths();
    promote(&staging, &database)
}

/// The unix promotion: look, then the move commit of the barrier (sync the
/// file, rename, sync the directory); the first failure stops it and is
/// returned, and the staging file stays where it was.
#[cfg(unix)]
fn promote(staging: &Path, database: &Path) -> io::Result<()> {
    look_at_staging(staging)?;
    pigeon_fsio::barrier::move_onto(staging, database)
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(unix, windows))]
    use std::fs;

    #[cfg(any(unix, windows))]
    use crate::key_files::create_new_private;
    #[cfg(unix)]
    use crate::key_files::every_sibling_file;

    /// A database `profile.db` in `directory`, and its lock.
    fn lock_in(directory: &tempfile::TempDir) -> ProfileLock {
        ProfileLock::acquire(&directory.path().join("profile.db")).expect("lock")
    }

    /// A staging file of `bytes`, owner-only, as the store creates it.
    #[cfg(any(unix, windows))]
    fn plant_staging(path: &Path, bytes: &[u8]) {
        use std::io::Write as _;
        let mut file = create_new_private(path).expect("staging file").into_file();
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
        pigeon_test_support::files::create_dir(&staging).expect("directory at the staging name");

        let error = refused_promotion(&directory);

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(fs::symlink_metadata(&staging).expect("stays").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_staging_name_is_refused_and_stays() {
        let directory = tempfile::tempdir().expect("tempdir");
        let staging = directory.path().join("profile.db.creating");
        pigeon_test_support::files::write(
            directory.path().join("elsewhere"),
            b"not a staging file",
        )
        .expect("file");
        pigeon_fsio::test_files::symlink("elsewhere", &staging).expect("symlink");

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

    #[cfg(unix)]
    #[test]
    fn a_promotion_minted_through_a_linked_directory_moves_the_files_of_the_canonical_database() {
        let directory = tempfile::tempdir().expect("tempdir");
        let real = directory.path().join("real");
        pigeon_test_support::files::create_dir(&real).expect("real directory");
        pigeon_fsio::test_files::symlink("real", directory.path().join("linked")).expect("symlink");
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
                pigeon_test_support::files::write(directory.join(name), b"victim")
                    .expect("victim file");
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
        pigeon_test_support::files::write(&database, b"the live database").expect("database");
        let mut lock = lock_in(&directory);

        let error = promote_staging(lock.staging_promotion()).expect_err("never replaced");

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&staging).expect("staging"), b"staged");
        assert_eq!(fs::read(&database).expect("database"), b"the live database");
    }
}
