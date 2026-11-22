// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 attempt list of a profile, `<db>.t1-attempts` (ADR 0008 section 2.10,
//! spec section 3.3; card PS-967, holder SL-HOLD-PS967 notes 3/6 and 7/6, ruling
//! 8/6).
//!
//! A T1 item is created only under a name this list holds, so an item whose
//! `CreateItem` answered past the bound and landed later is still named by a
//! record (holder SL-HOLD-PS966 F1, F2). The format and its two writers are
//! `pigeon_platform::key_files::{record_attempt, retire_attempts}`; this module
//! decides when an entry is recorded and retired:
//!
//! - [`KeyFiles::record_attempt`] records a prepared name under the profile lock
//!   and returns the attempt the durable write minted. It never removes anything;
//! - [`KeyFiles::create_t1`] writes the T1 locator and the key file of a new
//!   profile from that attempt, under the lock the attempt holds, after it re-read
//!   the list and found the name still there; only after both writes returned is
//!   the entry dropped. [`KeyFiles::create`] and [`KeyFiles::change_kind`] refuse a
//!   bare locator of kind `0x10`, so no T1 locator is written without a record;
//! - [`KeyFiles::clean_up_attempts`] removes the items of the entries that no live
//!   locator holds, in list order, and retires an entry only on
//!   `retires_the_record`; it stops at the first error, so a stalled store costs
//!   one bound per run (holder SL-HOLD-PS966 5/4 item 3);
//! - [`KeyFiles::remove_profile`] refuses while an entry is not retired
//!   ([`KeyFileError::KeyStoreNotReady`], user decision 2026-11-05).
//!   [`KeyFiles::clear_incomplete_creation`] keeps the entries, and the
//!   next creation at that path inherits them (user decision 2026-11-05); since
//!   card PS-963 both list the name of a locator of kind `0x10` once their key file
//!   is gone, before that file goes (module `removal`);
//! - [`KeyFiles::record_attempt`] and [`KeyFiles::create_t1`] list a stale locator
//!   of kind `0x10` left with no key file before anything is made (card PS-963).
//!
//! **The live rule.** A listed name is live only when the key file reads and
//! decodes, its header kind is `0x10`, and the locator of kind `0x10` decodes with
//! a payload equal to the name. No key file means no live name. A key file that
//! cannot be read or decoded, or a header of kind `0x10` whose locator is unusable,
//! is an unknown state: nothing is removed. A header of another kind makes no name
//! live, also when the locator of kind `0x10` holds a listed name (a stray of a
//! crash in a kind change or a creation).

use pigeon_platform::key_files::{
    ATTEMPT_LIST_MAX_LEN, AttemptList, KeyFileTarget, ReadError, RecordAttemptError,
    RecordedAttempt, SiblingFile,
};
use pigeon_platform::keystore::{
    FactorKind, FactorSource, KeyLocator, PreparedLocator, retires_the_record,
};
use pigeon_platform::profile_lock::ProfileLock;

use super::{KEY_FILE_MAX_LEN, KeyFile, KeyFiles, LOCATOR_MAX_LEN, Locator, check_pair};
use crate::error::{KeyFileError, StoreError};

/// The factor kind id of tier T1, `os-keychain` (ADR 0008 section 2.8): the id
/// of the named kind of `pigeon_platform::keystore`, never a copy of its byte.
pub(super) const T1_KIND: u8 = FactorKind::OsKeychain.id();

/// What one [`KeyFiles::clean_up_attempts`] run did. Counts only: no name, no path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanUpReport {
    /// Entries retired after their removal answered `Deleted` or `AbsentFinal`.
    pub retired: usize,
    /// Entries dropped without a call, because the live locator holds their name.
    pub dropped_live: usize,
    /// Entries kept for a later run (`AbsentPending`, an error, or not asked after
    /// the run stopped).
    pub kept: usize,
    /// Whether the run stopped at an error of the store.
    pub stopped: bool,
}

/// What the pending check of a removal found: no list, or a list that holds only
/// the live name, which the removal drops once the store answered.
pub(super) enum PendingAttempts {
    /// There is no list.
    NoList,
    /// The list holds this live name and nothing else.
    OnlyTheLiveName(KeyLocator),
}

impl KeyFiles<'_> {
    /// Records the name of `prepared` in the attempt list of this profile and
    /// returns the attempt the durable write minted, which holds `lock` until
    /// [`KeyFiles::create_t1`] consumes it. Removes nothing.
    ///
    /// Before the record, the stale step (card PS-963, holder SL-HOLD-PS963-r2 2/7
    /// W3): with no key file, a locator of kind `0x10` is the leftover of a crashed
    /// creation or removal, and its name is listed with origin `0x02` (its file
    /// stays; [`KeyFiles::create_t1`] overwrites it). Under a key file of another
    /// kind the locator of kind `0x10` is only read: an unusable one refuses, one
    /// that decodes is left for the stray path of the next unlock, which has the
    /// token. Under a header of kind `0x10`, or a key file that is too large or does
    /// not decode, there is no stale step. So no T1 item is made over an unusable
    /// or unlistable stale locator. With seven entries and a stale name, the name is
    /// listed as the eighth and the record is then [`KeyFileError::AttemptListFull`]:
    /// no name is lost.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before any file operation, when
    /// `lock` is not the lock of this database; from the stale step, with no
    /// attempt minted, [`KeyFileError::LocatorUnusable`], or the errors of the listing
    /// ([`KeyFileError::AttemptListFull`], [`KeyFileError::AttemptListMalformed`],
    /// [`StoreError::Io`]); [`KeyFileError::AttemptListFull`],
    /// [`KeyFileError::AttemptListMalformed`] or [`KeyFileError::AttemptAlreadyListed`]
    /// with the list unchanged; [`StoreError::Io`] when the key file, the locator or
    /// the list cannot be read, or the list cannot be written.
    pub fn record_attempt<'lock>(
        &self,
        lock: &'lock mut ProfileLock,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.take_a_stale_t1_locator_into_account(lock)?;
        self.files
            .record_attempt(Self::attempt_list_target(lock), prepared)
            .map_err(store_error_of)
    }

    /// The stale step of [`KeyFiles::record_attempt`], by the key file as stored.
    fn take_a_stale_t1_locator_into_account(
        &self,
        lock: &mut ProfileLock,
    ) -> Result<(), StoreError> {
        let key_file = match self
            .files
            .read_bounded(&self.key_file_path(), KEY_FILE_MAX_LEN)
        {
            Ok(bytes) => KeyFile::decode(&bytes, self.kdf_cost),
            Err(ReadError::NotFound) => {
                // Listed or no locator: go on. The file stays until `create_t1`.
                self.list_the_t1_name_without_a_key_file(lock)?;
                return Ok(());
            }
            Err(ReadError::TooLarge) => return Ok(()),
            Err(ReadError::Io(error)) => return Err(error.into()),
        };
        match key_file {
            // No listing without an unlock token (holder SL-HOLD-PS843 H5): read only.
            Ok(key_file) if key_file.factor_kind() != T1_KIND => {
                self.read_the_t1_locator().map(|_| ())
            }
            Ok(_) | Err(_) => Ok(()),
        }
    }

    /// Writes the key files of a new T1 profile from `attempt`: the locator of
    /// kind `0x10` holding the recorded name, then the key file, as
    /// [`KeyFiles::create`] does, under the lock the attempt holds. The list is
    /// re-read first: an attempt whose name is no longer listed writes nothing.
    /// After the key file was found absent and before the locator is written, a
    /// stale locator of kind `0x10` is listed with origin `0x02` (spec section
    /// 3.15.7), a name listed with `0x01` rewritten in place.
    /// Only after both writes returned is the entry dropped. A failure of that
    /// drop is not an error: the key file is the commit, and the next clean-up,
    /// removal or clearing finds the name live and drops it without a call
    /// (crash point c4 of holder SL-HOLD-PS967 note 4/6).
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before any file operation, when the
    /// lock of the attempt is not the lock of this database;
    /// [`KeyFileError::KindMismatch`] when `key_file` is not of kind `0x10`;
    /// [`KeyFileError::LocatorUnusable`] for a name above the locator cap;
    /// [`KeyFileError::AttemptNotListed`] or [`KeyFileError::AttemptListMalformed`]
    /// with nothing written; the errors of the stale listing
    /// ([`KeyFileError::LocatorUnusable`], [`KeyFileError::AttemptListFull`],
    /// [`KeyFileError::AttemptListMalformed`], [`StoreError::Io`]) with nothing
    /// written; otherwise the errors of [`KeyFiles::create`]. The entry stays
    /// listed after every error.
    pub fn create_t1(
        &self,
        mut attempt: RecordedAttempt<'_>,
        key_file: &KeyFile,
    ) -> Result<(), StoreError> {
        let name = attempt.locator().clone();
        let lock = attempt.lock_mut();
        self.refuse_the_lock_of_another_database(lock)?;
        let locator = Locator::new(T1_KIND, name.bytes().to_vec())?;
        check_pair(key_file, Some(&locator))?;
        let listed = self
            .read_attempt_list()?
            .is_some_and(|list| list.lists(&name));
        if !listed {
            return Err(StoreError::KeyFile(KeyFileError::AttemptNotListed));
        }
        self.refuse_an_existing_key_file()?;
        // A stale locator of kind `0x10` is listed with origin `0x02` before it is
        // overwritten; a name the stale step of the record listed is not written again.
        self.list_the_t1_name_without_a_key_file(lock)?;
        self.write_the_files_of_a_new_profile(lock, key_file, Some(&locator))?;
        // The key file is written: the profile exists. A failed drop leaves an
        // entry the live rule drops later, never an item without a record.
        let _ = self
            .files
            .retire_attempts(Self::attempt_list_target(lock), std::slice::from_ref(&name));
        Ok(())
    }

    /// Removes through `source` the items of the entries no live locator holds,
    /// in list order, and retires each entry whose removal retires the record;
    /// the entries the live locator holds are dropped without a call. Stops at
    /// the first error of `source`. Writes the list once, at the end, also after
    /// a stop. Never key loss: a failure here leaves every entry it did not retire.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before any file operation, when
    /// `lock` is not the lock of this database; [`KeyFileError::KindMismatch`] with
    /// nothing asked when `source` is not of kind `os-keychain`;
    /// [`KeyFileError::AttemptListMalformed`] with nothing asked; the errors of the
    /// key file or of the locator of kind `0x10` (an unknown live state) with
    /// nothing asked; [`StoreError::Io`] when the final write fails, with every
    /// entry kept (a repeat removal is safe: no name is created twice).
    pub fn clean_up_attempts(
        &self,
        lock: &mut ProfileLock,
        source: &dyn FactorSource,
    ) -> Result<CleanUpReport, StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        if source.kind() != FactorKind::OsKeychain {
            return Err(StoreError::KeyFile(KeyFileError::KindMismatch));
        }
        let Some(list) = self.read_attempt_list()? else {
            return Ok(CleanUpReport::default());
        };
        let live = self.live_name()?;
        let is_live = |name: &KeyLocator| live.as_ref() == Some(name);
        let mut report = CleanUpReport::default();
        let mut retired = Vec::new();
        for entry in list.entries().iter().filter(|entry| is_live(entry.name())) {
            retired.push(entry.name().clone());
            report.dropped_live += 1;
        }
        for entry in list.entries().iter().filter(|entry| !is_live(entry.name())) {
            if report.stopped {
                report.kept += 1;
                continue;
            }
            let outcome = source.remove(entry.name());
            if retires_the_record(&outcome) {
                retired.push(entry.name().clone());
                report.retired += 1;
            } else {
                report.kept += 1;
                report.stopped = outcome.is_err();
            }
        }
        if !retired.is_empty() {
            self.files
                .retire_attempts(Self::attempt_list_target(lock), &retired)?;
        }
        Ok(report)
    }

    /// The pending check of [`KeyFiles::remove_profile`], after its lock and source
    /// checks: reads only, so nothing is written before the store answered (holder
    /// SL-HOLD-PS963-r2 3/7 H2r step 3). A list whose every entry is the live name
    /// is [`PendingAttempts::OnlyTheLiveName`]; any other entry refuses.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::KeyStoreNotReady`] for an entry that is not live;
    /// [`KeyFileError::AttemptListMalformed`], or the errors of the key file or of
    /// the locator of kind `0x10` (an unknown live state), while the list exists.
    pub(super) fn pending_attempts_of_a_removal(&self) -> Result<PendingAttempts, StoreError> {
        let Some(list) = self.read_attempt_list()? else {
            return Ok(PendingAttempts::NoList);
        };
        let live = self.live_name()?.filter(|name| list.lists(name));
        let pending = list
            .entries()
            .iter()
            .any(|entry| live.as_ref() != Some(entry.name()));
        match live {
            Some(live) if !pending => Ok(PendingAttempts::OnlyTheLiveName(live)),
            _ => Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady)),
        }
    }

    /// The write that follows the pending check once the store answered (step 5):
    /// the live entry is dropped with no call, or, with no list, the temporaries of
    /// the list are swept (card PS-967).
    pub(super) fn drop_the_live_entry(
        &self,
        lock: &mut ProfileLock,
        pending: PendingAttempts,
    ) -> Result<(), StoreError> {
        let names = match pending {
            PendingAttempts::NoList => Vec::new(),
            PendingAttempts::OnlyTheLiveName(live) => vec![live],
        };
        Ok(self
            .files
            .retire_attempts(Self::attempt_list_target(lock), &names)?)
    }

    /// The list of this profile, `None` when there is no file.
    pub(super) fn read_attempt_list(&self) -> Result<Option<AttemptList>, StoreError> {
        let path = self.sibling(SiblingFile::AttemptList);
        match self.files.read_bounded(&path, ATTEMPT_LIST_MAX_LEN) {
            Ok(bytes) => AttemptList::decode(&bytes)
                .map(Some)
                .map_err(|_| StoreError::KeyFile(KeyFileError::AttemptListMalformed)),
            Err(ReadError::NotFound) => Ok(None),
            Err(ReadError::TooLarge) => {
                Err(StoreError::KeyFile(KeyFileError::AttemptListMalformed))
            }
            Err(ReadError::Io(error)) => Err(error.into()),
        }
    }

    /// The name the live rule of the module documentation makes live, if any.
    fn live_name(&self) -> Result<Option<KeyLocator>, StoreError> {
        let key_file = match self
            .files
            .read_bounded(&self.key_file_path(), KEY_FILE_MAX_LEN)
        {
            Ok(bytes) => KeyFile::decode(&bytes, self.kdf_cost)?,
            Err(ReadError::NotFound) => return Ok(None),
            Err(ReadError::TooLarge) => {
                return Err(StoreError::KeyFile(KeyFileError::KeyFileMalformed));
            }
            Err(ReadError::Io(error)) => return Err(error.into()),
        };
        if key_file.factor_kind() != T1_KIND {
            return Ok(None);
        }
        match self
            .files
            .read_bounded(&self.locator_path(T1_KIND), LOCATOR_MAX_LEN)
        {
            Ok(bytes) => Ok(Some(KeyLocator::new(
                Locator::decode(T1_KIND, &bytes)?.payload().to_vec(),
            ))),
            Err(ReadError::NotFound | ReadError::TooLarge) => {
                Err(StoreError::KeyFile(KeyFileError::LocatorUnusable))
            }
            Err(ReadError::Io(error)) => Err(error.into()),
        }
    }

    /// The target of the attempt list, minted from `lock`. Call it only after
    /// [`KeyFiles::refuse_the_lock_of_another_database`].
    fn attempt_list_target(lock: &mut ProfileLock) -> KeyFileTarget<'_> {
        lock.sibling_target(SiblingFile::AttemptList)
    }
}

/// [`KeyFileError::T1LocatorNeedsAnAttempt`] for a locator of kind `0x10`: the one
/// writer of a T1 locator is [`KeyFiles::create_t1`] (holder SL-HOLD-PS967 3/6).
pub(super) fn refuse_a_bare_t1_locator(locator: Option<&Locator>) -> Result<(), StoreError> {
    if locator.is_some_and(|locator| locator.kind() == T1_KIND) {
        Err(StoreError::KeyFile(KeyFileError::T1LocatorNeedsAnAttempt))
    } else {
        Ok(())
    }
}

/// The store error of a refused record.
const fn store_error_of(error: RecordAttemptError) -> StoreError {
    match error {
        RecordAttemptError::Full => StoreError::KeyFile(KeyFileError::AttemptListFull),
        RecordAttemptError::Malformed => StoreError::KeyFile(KeyFileError::AttemptListMalformed),
        RecordAttemptError::Duplicate => StoreError::KeyFile(KeyFileError::AttemptAlreadyListed),
        RecordAttemptError::WrongTarget => StoreError::Io(std::io::ErrorKind::InvalidInput),
        RecordAttemptError::Io(kind) => StoreError::Io(kind),
    }
}
