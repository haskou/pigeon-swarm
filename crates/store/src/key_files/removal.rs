// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a whole profile from the disk: the database, its `SQLite` sidecars, the key
//! file, every locator and the T1 item, under the profile lock of that database (ADR 0008
//! sections 2.10 and 3).
//!
//! The order keeps the profile openable until nothing can be lost: the lock of another database is
//! refused before any file operation; the database and its sidecars go first, the key file only
//! when all of them went, the locators only after the key file; each file goes with its
//! temporaries, which hold sealed wraps. A profile whose T1 attempt list holds an entry that is not
//! retired is not removed ([`KeyFileError::KeyStoreNotReady`]). The T1 item goes with the profile
//! (ADR 0008 section 2.3 rule 7 (d)): after the key file (the commit) its name is listed with
//! origin `0x02` before the file goes, and the one clean-up of the list removes the item. A key
//! file that is alone has its own call, which keeps this order and never names the database. A
//! clearing removes only what the files prove to be a creation's leftover (module
//! `incomplete_creation`). `<db>.lock` is never removed. Reasons: ADR 0008 section 2.10.

use pigeon_platform::key_files::{ATTEMPT_LIST_MAX_LEN, ReadError, SiblingFile, has_temporaries};
use pigeon_platform::keystore::{Availability, FactorKind, FactorSource};
use pigeon_platform::profile_lock::ProfileLock;

use super::attempts::T1_KIND;
use super::locator::kinds_with_a_locator;
use super::superseded::StrayT1;
use super::{KeyFiles, locator_max_len};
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
    /// The files are gone, and a file that holds no secret could not be removed: a
    /// hardware locator, a T1 locator whose name is listed, or the mark of a
    /// question to the security chip.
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
    /// sidecars; (7) the key file, the commit; (8) the hardware locators and the mark
    /// of a question to the chip, each tried; (9) the `0x10` name listed, then its
    /// file removed; (10) one [`KeyFiles::clean_up_attempts`] when a name was listed,
    /// which removes at most that item (the pending check left no other entry).
    /// Nothing is written or removed before step 5.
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
        self.refuse_another_lock_or_source(lock, source)?;
        self.remove_in_order(lock, source, Self::remove_database_files)
    }

    /// Whether the key file is alone: one is there, damaged or not, with no database
    /// and no staging database. Reads only, takes no lock.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] for a name that cannot be read, never taken for an
    /// absence.
    pub fn key_file_is_alone(&self) -> Result<bool, StoreError> {
        match self.find_incomplete_creation() {
            Err(StoreError::KeyFile(KeyFileError::KeyFileWithoutDatabase)) => Ok(true),
            Ok(_) | Err(StoreError::StorageMissingOrPresent) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Removes a key file that is alone ([`KeyFiles::key_file_is_alone`], read under
    /// `lock` before anything else) and what belongs to it, in the order of
    /// [`KeyFiles::remove_profile`], but step 6 removes only the side files of the
    /// database. The name of the database is never removed, so a database that
    /// somebody puts back after the look keeps every byte; a side file put back then
    /// goes. `None`, with nothing written or removed, when the key file is not alone.
    ///
    /// # Errors
    ///
    /// As [`KeyFiles::remove_profile`], and [`StoreError::Io`], with nothing written
    /// or removed, when the look cannot read a name.
    pub fn remove_key_file_alone(
        &self,
        lock: &mut ProfileLock,
        source: &dyn FactorSource,
    ) -> Result<Option<ProfileRemoved>, StoreError> {
        self.refuse_another_lock_or_source(lock, source)?;
        if !self.key_file_is_alone()? {
            return Ok(None);
        }
        self.remove_in_order(lock, source, Self::remove_database_side_files)
            .map(Some)
    }

    /// Steps 1 and 2 of [`KeyFiles::remove_profile`].
    fn refuse_another_lock_or_source(
        &self,
        lock: &ProfileLock,
        source: &dyn FactorSource,
    ) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        if source.kind() == FactorKind::OsKeychain {
            Ok(())
        } else {
            Err(StoreError::KeyFile(KeyFileError::KindMismatch))
        }
    }

    /// Steps 3 to 10 of [`KeyFiles::remove_profile`], the one body of both removals:
    /// `remove_the_database` is step 6.
    fn remove_in_order(
        &self,
        lock: &mut ProfileLock,
        source: &dyn FactorSource,
        remove_the_database: fn(&Self, &mut ProfileLock) -> Result<(), StoreError>,
    ) -> Result<ProfileRemoved, StoreError> {
        let pending = self.pending_attempts_of_a_removal()?;
        self.refuse_a_store_that_is_not_ready(source)?;
        self.drop_the_live_entry(lock, pending)?;
        remove_the_database(self, lock)?;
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
    /// ([`StoreError::StorageMissingOrPresent`], [`KeyFileError::KeyFileWithoutDatabase`],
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

    /// Whether a locator of any kind, the attempt list, the mark of a question to
    /// the chip, or a temporary of one of them or of the key file is at the path:
    /// what a removal or a creation that stopped can leave with no key file. A
    /// temporary counts because it holds a sealed wrap. Says nothing of the database or the key
    /// file itself. Reads only, takes no lock.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] for a name that cannot be read, never taken for an
    /// absence.
    pub fn removal_remains(&self) -> Result<bool, StoreError> {
        if has_temporaries(&self.key_file_path())? {
            return Ok(true);
        }
        let locators =
            kinds_with_a_locator().map(|kind| (SiblingFile::Locator(kind), locator_max_len(kind)));
        let others = [
            (SiblingFile::AttemptList, ATTEMPT_LIST_MAX_LEN),
            (SiblingFile::ChipAsked, 0),
        ];
        for (file, cap) in locators.chain(others) {
            let path = self.sibling(file);
            match self.files.read_bounded(&path, cap) {
                Ok(_) | Err(ReadError::TooLarge) => return Ok(true),
                Err(ReadError::NotFound) => {}
                Err(ReadError::Io(error)) => return Err(error.into()),
            }
            if has_temporaries(&path)? {
                return Ok(true);
            }
        }
        Ok(false)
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
        match self.clean_up_attempts_ungated(lock, source) {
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
        let database = self.files.remove(lock.database_target());
        let side_files = self.remove_database_side_files(lock);
        database.map_err(StoreError::from).and(side_files)
    }

    /// Each sidecar of the database, every one tried, and never the database; the
    /// first failure is returned after the last attempt.
    fn remove_database_side_files(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        let mut first_failure = None;
        for sidecar in DATABASE_SIDECARS {
            if let Err(failure) = self.files.remove(lock.sibling_target(sidecar)) {
                first_failure.get_or_insert(failure);
            }
        }
        first_failure.map_or(Ok(()), |failure| Err(failure.into()))
    }

    /// The locator of every hardware kind and the mark of a question to the chip,
    /// every one tried; the first failure is returned after the last attempt.
    fn remove_the_hardware_locators(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        let mut first_failure = None;
        let locators = hardware_kinds().map(SiblingFile::Locator);
        for file in locators.chain([SiblingFile::ChipAsked]) {
            if let Err(failure) = self.files.remove(lock.sibling_target(file)) {
                first_failure.get_or_insert(failure);
            }
        }
        first_failure.map_or(Ok(()), |failure| Err(failure.into()))
    }
}
