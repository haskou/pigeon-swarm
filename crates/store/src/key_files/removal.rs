// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a whole profile from the disk: the database, its `SQLite`
//! sidecars, the key file, every locator and the T1 item, under the profile lock
//! of that database (ADR 0008 sections 2.10 and 3).
//!
//! Why the order and the lock:
//!
//! - the lock of another database is refused before any file operation; the
//!   caller hands over the lock of the profile it closed, so no other process can
//!   open or create the profile between the close and the removal and lose its
//!   files under it;
//! - the database and its sidecars go first, each tried; the key file goes only
//!   when all of them went, because while it is there the profile can still be
//!   opened: a removal stopped half way never leaves a database nothing can
//!   unlock next to a path that looks free;
//! - the locators go only after the key file: a locator removed while its key
//!   file stays is key loss for T0 and T1; one left after it holds no secret;
//! - each key file and locator goes with its temporaries (`<file>.tmp`,
//!   `<file>.tmp-<n>`), which hold sealed wraps: the target of the removal sweeps
//!   them first (`pigeon_platform::key_files`), so a file that is gone has none
//!   left, and one that cannot go keeps its file;
//! - a profile whose T1 attempt list holds an entry that is not retired is not
//!   removed ([`KeyFileError::KeyStoreNotReady`]): an item may still land under
//!   that name, and the list is its only record. The entry the live locator holds
//!   is dropped once the store answered, so a profile whose only entry is live goes;
//! - **the T1 item goes with the profile** (ADR 0008 section 2.3 rule 7 (d)): a
//!   decoding `0x10` locator makes the removal ask the store first, and
//!   `Temporary` refuses with nothing written or removed. After the key file (the
//!   commit; no error from there on, only a [`ProfileRemoved`]) its name is listed
//!   with origin `0x02` before the file goes, and the one clean-up of the list
//!   removes the item and retires the name; a name it could not finish stays on
//!   the disk for the next clean-up at this path;
//! - a clearing lists the name the same way and asks the store nothing. Removing
//!   the item first was rejected: a file removal failing after it would leave a
//!   database nothing can unlock, with no retry;
//! - a clearing removes only what the files prove to be a creation's leftover
//!   (module `incomplete_creation`): a key file with no database and no staging
//!   database is the only wrap of a moved database and stays with its locators;
//!   the key file goes first and the staging database last, so the proof outlives
//!   the key file;
//! - `<db>.lock` is never removed (no `SiblingFile` names it): removing it would
//!   let two openers lock two different files of one name.

use pigeon_platform::key_files::SiblingFile;
use pigeon_platform::keystore::{Availability, FactorKind, FactorSource};
use pigeon_platform::profile_lock::ProfileLock;

use super::KeyFiles;
use super::attempts::T1_KIND;
use super::locator::kinds_with_a_locator;
use super::superseded::StrayT1;
use crate::error::{KeyFileError, StoreError};

/// The files `SQLite` may leave next to a database.
const DATABASE_SIDECARS: [SiblingFile; 3] =
    [SiblingFile::Wal, SiblingFile::Shm, SiblingFile::Journal];

/// The hardware kinds that have a locator (ADR 0008 section 2.8, tier T0):
/// every kind with a locator but `0x10`, removed plainly, each tried. The
/// locator of kind `0x10` is never in this loop: it goes only after its name is
/// listed.
fn hardware_kinds() -> impl Iterator<Item = u8> {
    kinds_with_a_locator().filter(|kind| *kind != T1_KIND)
}

/// How a profile removal ended once its key file was gone. Data-free: it names
/// no file and no item. Ranked from the worst: [`Self::T1ItemKept`],
/// [`Self::UnusableT1LocatorKept`], [`Self::LocatorKept`], [`Self::Complete`];
/// the worst one that applies is answered.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRemoved {
    /// Every file of the profile is gone, and its T1 item, if it had one, is
    /// removed.
    Complete,
    /// The files are gone, and the T1 item may still be in the store: its name
    /// stays recorded, on the attempt list or in its locator file, and the next
    /// clean-up at this path removes it.
    T1ItemKept,
    /// The files are gone, and a locator of kind `0x10` that names no usable item
    /// is kept as it was (an unusable locator deletes nothing, ADR 0008 section
    /// 2.10).
    UnusableT1LocatorKept,
    /// The files are gone, and a locator file could not be removed: a hardware
    /// locator, or a T1 locator whose name is listed. It holds no secret.
    LocatorKept,
}

/// What became of the locator of kind `0x10` once no key file names it.
enum T1Settled {
    /// There was none; the sweep of the temporaries a crashed write of it left
    /// answered this.
    Absent(Result<(), StoreError>),
    /// Its name is listed and its file is gone.
    Removed,
    /// Its name is listed, and its file could not go.
    FileKept(StoreError),
}

impl KeyFiles<'_> {
    /// Removes the profile of this database and its T1 item, in the order of the
    /// module documentation. A missing file is not a failure. The product passes
    /// `pigeon_platform::keystore::os_keychain_source()` as `source`.
    ///
    /// `lock` must be the lock of this database, and the database must be closed
    /// (an open database cannot be removed on every platform); the caller releases
    /// the lock only after this returns.
    ///
    /// Steps: (1) the lock; (2) the kind of `source`; (3) the pending check of the
    /// attempt list, read only; (4) the `0x10` locator, read with its cap: only when
    /// it decodes is `source` asked, once, whether the store is there; (5) the live
    /// entry dropped, or the list's temporaries swept; (6) the database and its
    /// sidecars; (7) the key file, the commit; (8) the hardware locators, each tried;
    /// (9) the `0x10` name listed, then its file removed; (10) one
    /// [`KeyFiles::clean_up_attempts`] when a name was listed, which removes at most
    /// that item (the pending check left no other entry). Nothing is written or
    /// removed before step 5.
    ///
    /// # Errors
    ///
    /// Only before the key file went, with the key file and every locator kept:
    /// [`KeyFileError::LockOfAnotherDatabase`] before any file operation;
    /// [`KeyFileError::KindMismatch`] before any read when `source` is not of kind
    /// `os-keychain`; with nothing written or removed,
    /// [`KeyFileError::KeyStoreNotReady`] while an attempt entry is not retired or
    /// when the store answers `Temporary`, [`KeyFileError::AttemptListMalformed`] or
    /// the error of an unreadable key file or T1 locator while the list exists (an
    /// unknown live state), and [`StoreError::Io`] when the locator
    /// of kind `0x10` cannot be read; [`StoreError::Io`] when the list cannot be
    /// written, a database file cannot go (every other one was still tried) or the
    /// key file cannot go.
    pub fn remove_profile(
        &self,
        lock: &mut ProfileLock,
        source: &dyn FactorSource,
    ) -> Result<ProfileRemoved, StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        if source.kind() != FactorKind::OsKeychain {
            return Err(StoreError::KeyFile(KeyFileError::KindMismatch));
        }
        let pending = self.pending_attempts_of_a_removal()?;
        self.refuse_a_store_that_is_not_ready(source)?;
        self.drop_the_live_entry(lock, pending)?;
        self.remove_database_files(lock)?;
        self.files.remove(Self::key_file_target(lock))?;
        // The key file is the commit: from here on, no error.
        let hardware_kept = self.remove_the_hardware_locators(lock).is_err();
        let t1 = self.finish_the_t1_item(lock, source);
        Ok(if t1 == ProfileRemoved::Complete && hardware_kept {
            ProfileRemoved::LocatorKept
        } else {
            t1
        })
    }

    /// Removes what a creation that did not finish left behind, only when the
    /// files at the path prove it ([`KeyFiles::find_incomplete_creation`], read
    /// under `lock`): no database file, and no key file or a key file beside its
    /// staging database `<db>.creating`. With the database there, the key file is
    /// the one that opens it; with a key file and no staging database, the
    /// database was moved away and the key file is its only wrap; either way
    /// nothing is removed. Anything else at the database path (a directory an
    /// activation could not rename onto) is no database. Callers: the creation of
    /// a profile and the activation of a new device (`pigeon-sdk`).
    ///
    /// The order once the proof holds: the key file first (its target sweeps its
    /// temporaries), then the locators, then the staging database and its journal
    /// last, so a clearing stopped half way never leaves a key file without the
    /// staging database that proves it is a leftover. A key file that cannot go
    /// keeps every locator and the staging files.
    ///
    /// Held from before the check until after the last removal, `lock` keeps
    /// every other creator of this profile out: a creation in flight in another
    /// process holds it, so its key file is never taken for a leftover.
    ///
    /// Once the key file went: the hardware locators, each tried, then the `0x10`
    /// locator, listed with origin `0x02` (a `0x01` entry rewritten, spec section
    /// 3.15.7) before its file goes; a list it cannot write (full, malformed) keeps
    /// that locator. The clearing refuses nothing for a pending list, drops no entry
    /// and asks the credential store nothing: the next creation at this path
    /// inherits the entries, and its clean-up removes their items.
    ///
    /// # Errors
    ///
    /// With nothing read, written or removed:
    /// [`KeyFileError::LockOfAnotherDatabase`] before any file operation, when
    /// `lock` is not the lock of this database. With nothing removed or written:
    /// the refusals of [`KeyFiles::find_incomplete_creation`]
    /// ([`StoreError::DatabaseFile`], [`KeyFileError::KeyFileWithoutDatabase`],
    /// [`StoreError::Io`] of a name that cannot be read). Then [`StoreError::Io`]
    /// when the key file cannot go, with every locator and the staging files kept;
    /// then the first failure of the staging files, each tried, as
    /// [`StoreError::Io`]; then the listing of the locator of kind `0x10`
    /// ([`KeyFileError::LocatorUnusable`], [`KeyFileError::AttemptListFull`],
    /// [`KeyFileError::AttemptListMalformed`], the locator kept), which outranks a
    /// failed hardware locator; then [`StoreError::Io`] of a hardware locator, of
    /// the listing or of the removal of the listed locator.
    pub fn clear_incomplete_creation(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.find_incomplete_creation()?;
        self.files.remove(Self::key_file_target(lock))?;
        let locators = self.clear_the_locators(lock);
        // Last: the staging database is the proof of a leftover while a key file
        // is there (module `incomplete_creation`).
        let staging = self.remove_staging_files(lock);
        staging.and(locators)
    }

    /// Step 4 of [`KeyFiles::remove_profile`]: [`KeyFileError::KeyStoreNotReady`]
    /// when the locator of kind `0x10` decodes and the store answers `Temporary`.
    /// No locator, or an unusable one, asks the store nothing.
    fn refuse_a_store_that_is_not_ready(
        &self,
        source: &dyn FactorSource,
    ) -> Result<(), StoreError> {
        match self.read_the_t1_locator() {
            Ok(None) | Err(StoreError::KeyFile(KeyFileError::LocatorUnusable)) => Ok(()),
            Ok(Some(_)) => match source.available() {
                Availability::Temporary(_) => {
                    Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
                }
                Availability::Present | Availability::Absent => Ok(()),
            },
            Err(error) => Err(error),
        }
    }

    /// Steps 9 and 10 of [`KeyFiles::remove_profile`], after the key file: the
    /// outcome of the locator of kind `0x10` and of its item.
    fn finish_the_t1_item(
        &self,
        lock: &mut ProfileLock,
        source: &dyn FactorSource,
    ) -> ProfileRemoved {
        let file_kept = match self.settle_a_t1_locator_without_a_key_file(lock) {
            Ok(T1Settled::Absent(Ok(()))) => return ProfileRemoved::Complete,
            Ok(T1Settled::Absent(Err(_))) => return ProfileRemoved::LocatorKept,
            Ok(T1Settled::Removed) => false,
            Ok(T1Settled::FileKept(_)) => true,
            Err(StoreError::KeyFile(KeyFileError::LocatorUnusable)) => {
                return ProfileRemoved::UnusableT1LocatorKept;
            }
            // Not listed: the name stays in its locator file.
            Err(_) => return ProfileRemoved::T1ItemKept,
        };
        match self.clean_up_attempts(lock, source) {
            Ok(report) if report.kept == 0 && file_kept => ProfileRemoved::LocatorKept,
            Ok(report) if report.kept == 0 => ProfileRemoved::Complete,
            Ok(_) | Err(_) => ProfileRemoved::T1ItemKept,
        }
    }

    /// The locators of [`KeyFiles::clear_incomplete_creation`], after its key
    /// file went, with the ranking of its errors.
    fn clear_the_locators(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        let hardware = self.remove_the_hardware_locators(lock);
        let t1 = match self.settle_a_t1_locator_without_a_key_file(lock) {
            Ok(T1Settled::Absent(swept)) => swept,
            Ok(T1Settled::Removed) => Ok(()),
            Ok(T1Settled::FileKept(error)) | Err(error) => Err(error),
        };
        match (t1, hardware) {
            (
                Err(
                    error @ StoreError::KeyFile(
                        KeyFileError::LocatorUnusable
                        | KeyFileError::AttemptListFull
                        | KeyFileError::AttemptListMalformed,
                    ),
                ),
                _,
            )
            | (_, Err(error)) => Err(error),
            (t1, Ok(())) => t1,
        }
    }

    /// The locator of kind `0x10` with no key file: its name listed through the
    /// entry without a key file, then its file removed, only on
    /// [`StrayT1::Listed`]; kept on an error. Used by the removal and the clearing
    /// only: a record never removes it.
    ///
    /// With no file, its target is still removed, which sweeps the temporaries of
    /// a crashed write. Each names an item that is listed (its writers write only a
    /// listed attempt's name, the entry goes only after the rename) or removed, so
    /// no name is lost.
    fn settle_a_t1_locator_without_a_key_file(
        &self,
        lock: &mut ProfileLock,
    ) -> Result<T1Settled, StoreError> {
        Ok(match self.list_the_t1_name_without_a_key_file(lock)? {
            StrayT1::Absent => T1Settled::Absent(
                self.files
                    .remove(Self::locator_target(lock, T1_KIND))
                    .map_err(StoreError::from),
            ),
            StrayT1::Listed => match self.files.remove(Self::locator_target(lock, T1_KIND)) {
                Ok(()) => T1Settled::Removed,
                Err(error) => T1Settled::FileKept(error.into()),
            },
        })
    }

    /// The database and each of its sidecars, every one tried; the first
    /// failure is returned after the last attempt.
    fn remove_database_files(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        let mut first_failure = self.files.remove(lock.database_target()).err();
        for sidecar in DATABASE_SIDECARS {
            if let Err(failure) = self.files.remove(lock.sibling_target(sidecar)) {
                first_failure.get_or_insert(failure);
            }
        }
        first_failure.map_or(Ok(()), |failure| Err(failure.into()))
    }

    /// The locator of every hardware kind, every one tried; the first failure is
    /// returned after the last attempt.
    fn remove_the_hardware_locators(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        let mut first_failure = None;
        for kind in hardware_kinds() {
            if let Err(failure) = self.files.remove(Self::locator_target(lock, kind)) {
                first_failure.get_or_insert(failure);
            }
        }
        first_failure.map_or(Ok(()), |failure| Err(failure.into()))
    }
}
