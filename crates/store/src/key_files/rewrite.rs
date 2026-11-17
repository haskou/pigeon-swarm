// SPDX-License-Identifier: AGPL-3.0-only
//! The operations that change a profile's key files after creation (ADR 0008
//! sections 2.9 and 2.10): the re-wrap of the root key, the kind change, and
//! the removal of the locators a crash left behind. Split from the parent
//! module so each file has one responsibility (card PS-851); reading and
//! creating the files stay in the parent, and the move onto T1 and the listing
//! of a T1 name whose locator goes are in the sibling module `superseded`
//! (card PS-843).
//!
//! **A T1 locator never goes before its name is listed** (card PS-843, holder
//! SL-HOLD-PS843-r2 2/6 W4 and W5). Removing the locator of kind `0x10` would
//! leave its item in the credential store with nothing naming it, so both
//! removers here list the name with origin `0x02` first and remove the file only
//! after that write returned; the item goes through
//! [`KeyFiles::clean_up_attempts`]. A kind change never answers an error once its
//! new key file is durable: what is left behind is reported as
//! [`KindChanged::OldFactorKept`] and finished by a later unlock or clean-up.
//!
//! Each of the three takes the profile lock of its database as
//! `&mut ProfileLock` and refuses the lock of another database first, before
//! any read, write or remove (card PS-862, holder decision SL-PS842H on
//! PS-842). Why a lock argument and not a rule on who may call:
//!
//! - no lock, in any way the method is named or called (path, `use` rename,
//!   UFCS, `Self::`, the function as a value, a macro), is a missing argument
//!   and does not compile;
//! - the lock of another profile is refused at run time with
//!   [`KeyFileError::LockOfAnotherDatabase`] and no file operation;
//! - the exclusive borrow outlives the call, so the lock cannot be dropped
//!   while a rewrite runs, and one lock cannot serve two rewrites at once in
//!   this process; another handle or process cannot hold a second lock of
//!   the database (`flock`), so a kind change, a re-wrap and a locator removal
//!   never interleave. Without that, a re-wrap that read kind K, then a kind
//!   change from K, then the re-wrap's write would leave a key file of kind K
//!   whose locator the kind change removed (SL-PS842H follow-up, MEDIUM);
//! - a lock cannot be forged: `ProfileLock::acquire` is its only constructor;
//! - every write and removal goes to a `KeyFileTarget` minted from that lock
//!   (card PS-865): the lock-bound target names the files of the lock's
//!   database, and the platform mutators take nothing else.

use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::key_files::MAX_ATTEMPTS;
use pigeon_platform::keystore::{FactorKind, FactorSource, KeyLocator};
use pigeon_platform::profile_lock::ProfileLock;

use super::attempts::T1_KIND;
use super::locator::KINDS_WITH_A_LOCATOR;
use super::superseded::StrayT1;
use super::{KIND_NONE, KeyFile, KeyFiles, Locator, check_pair};
use crate::error::{KeyFileError, StoreError};

/// How a kind change ended once its new key file was durable (holder
/// SL-HOLD-PS843-r2 2/6 W5). Data-free: it names no file and no item.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KindChanged {
    /// The profile opens under the new kind, and nothing of the old one is left:
    /// its locator is gone and, away from T1, its item is removed.
    Complete,
    /// The profile opens under the new kind, and something of the old one is
    /// still on the disk or in the credential store (an old locator that could not
    /// be removed, or an old T1 name still on the attempt list). Not a failure: the
    /// next unlock removes a stray locator and the next clean-up the listed item.
    OldFactorKept,
}

impl KeyFiles<'_> {
    /// Replaces the wrapped root key when the kind does not change (password
    /// change, raised parameters, floor re-wrap): one atomic write. The stored
    /// wrapped database key is carried over byte for byte; this function
    /// cannot replace or drop it (review SL-R-PS021 finding 4).
    ///
    /// `lock` must be the lock of this database (see the module
    /// documentation): held across the read and the write, it keeps a kind
    /// change from running in between.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before anything is read, when
    /// `lock` is not the lock of this database; [`KeyFileError::KindMismatch`]
    /// if `root_key` names another kind than the stored one, the errors of
    /// [`KeyFiles::read_for_unlock`], and [`StoreError::Io`].
    pub fn replace_root_key(
        &self,
        lock: &mut ProfileLock,
        root_key: &WrappedRootKey,
    ) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        let (current, _) = self.read_for_unlock()?;
        if current.factor_kind() != root_key.factor_kind_id() {
            return Err(StoreError::KeyFile(KeyFileError::KindMismatch));
        }
        let replaced = KeyFile {
            root_key: root_key.clone(),
            database_key: current.database_key,
        };
        self.files
            .write_atomically(Self::key_file_target(lock), &replaced.encode())?;
        Ok(())
    }

    /// An explicit kind change (ADR 0008 section 2.9 rule 3), in the order of
    /// section 2.10: new locator, new key file, then the old kind's locator
    /// removed. As in [`KeyFiles::replace_root_key`], only the wrapped root key is
    /// given; the stored database key is carried over unchanged. `lock` must be
    /// the lock of this database (see the module documentation). A move onto T1
    /// is [`KeyFiles::change_kind_to_t1`], from the token of a checked T1 re-wrap
    /// (card PS-973): this refuses a new locator of kind `0x10`.
    ///
    /// `source` is required and is asked only when the old kind is `0x10`
    /// (holder SL-HOLD-PS843-r2 2/6 W5): the product passes
    /// `pigeon_platform::keystore::os_keychain_source()`. Away from T1 every
    /// refusal comes before step 1: a source of another kind, a malformed attempt
    /// list, a full list that does not hold the old name, and an old locator with
    /// no name. After step 2 the old name is listed with origin `0x02`, the old
    /// locator removed, and [`KeyFiles::clean_up_attempts`] run with `source`;
    /// [`KindChanged::Complete`] only when the old name is no longer listed.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before anything is read, when
    /// `lock` is not the lock of this database;
    /// [`KeyFileError::T1LocatorNeedsAnAttempt`] before anything is read for a
    /// new locator of kind `0x10`; the errors of [`KeyFiles::read_for_unlock`];
    /// [`KeyFileError::KindMismatch`] when `root_key` and `new_locator` disagree,
    /// the kind does not change, or, away from T1, `source` is not of kind
    /// `os-keychain`; away from T1, [`KeyFileError::AttemptListMalformed`],
    /// [`KeyFileError::AttemptListFull`] or [`KeyFileError::LocatorUnusable`] (an old
    /// locator with an empty payload); [`StoreError::Io`] from the list read or
    /// from step 1 or 2. Every error leaves the files opening under the old kind:
    /// after step 2 there is none.
    pub fn change_kind(
        &self,
        lock: &mut ProfileLock,
        root_key: &WrappedRootKey,
        new_locator: Option<&Locator>,
        source: &dyn FactorSource,
    ) -> Result<KindChanged, StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        super::attempts::refuse_a_bare_t1_locator(new_locator)?;
        let (current, current_locator) = self.read_for_unlock()?;
        let old_kind = current.factor_kind();
        let key_file = KeyFile {
            root_key: root_key.clone(),
            database_key: current.database_key,
        };
        if old_kind == key_file.factor_kind() {
            return Err(StoreError::KeyFile(KeyFileError::KindMismatch));
        }
        check_pair(&key_file, new_locator)?;
        let old_t1_name = if old_kind == T1_KIND {
            Some(self.refuse_a_change_away_from_t1(source, current_locator.as_ref())?)
        } else {
            None
        };
        if let Some(locator) = new_locator {
            self.files.write_atomically(
                Self::locator_target(lock, locator.kind()),
                &locator.encode(),
            )?;
        }
        self.files
            .write_atomically(Self::key_file_target(lock), &key_file.encode())?;
        // Step 2 is the commit: from here on, no error.
        Ok(match old_t1_name {
            Some(old_name) => self.finish_a_change_away_from_t1(lock, source, &old_name),
            None if old_kind == KIND_NONE => KindChanged::Complete,
            None => self.remove_the_old_locator(lock, old_kind),
        })
    }

    /// The refusals of a change away from T1, before step 1 (holder
    /// SL-HOLD-PS843-r2 2/6 W5): the source kind, the list, its slot for the old
    /// name, and that name itself. Returns the old name: the payload of the
    /// locator `read_for_unlock` returned.
    fn refuse_a_change_away_from_t1(
        &self,
        source: &dyn FactorSource,
        old_locator: Option<&Locator>,
    ) -> Result<KeyLocator, StoreError> {
        if source.kind() != FactorKind::OsKeychain {
            return Err(StoreError::KeyFile(KeyFileError::KindMismatch));
        }
        let old_name = old_locator
            .map(|locator| KeyLocator::new(locator.payload().to_vec()))
            .filter(|name| !name.bytes().is_empty())
            .ok_or(StoreError::KeyFile(KeyFileError::LocatorUnusable))?;
        if let Some(list) = self.read_attempt_list()?
            && !list.lists(&old_name)
            && list.entries().len() >= MAX_ATTEMPTS
        {
            return Err(StoreError::KeyFile(KeyFileError::AttemptListFull));
        }
        Ok(old_name)
    }

    /// After step 2 of a change away from T1: list the old name, remove the old
    /// locator, run the clean-up, then look whether the old name is still listed.
    /// Every failure is [`KindChanged::OldFactorKept`], never an error.
    fn finish_a_change_away_from_t1(
        &self,
        lock: &mut ProfileLock,
        source: &dyn FactorSource,
        old_name: &KeyLocator,
    ) -> KindChanged {
        // `Absent` cannot follow the read before step 1 under the same lock; were
        // it to, the old name is in no file, so it is not reported complete.
        let Ok(StrayT1::Listed) = self.list_the_stray_t1_name(lock) else {
            return KindChanged::OldFactorKept;
        };
        if self
            .files
            .remove(Self::locator_target(lock, T1_KIND))
            .is_err()
            || self.clean_up_attempts(lock, source).is_err()
        {
            return KindChanged::OldFactorKept;
        }
        match self.read_attempt_list() {
            Ok(None) => KindChanged::Complete,
            Ok(Some(list)) if !list.lists(old_name) => KindChanged::Complete,
            Ok(Some(_)) | Err(_) => KindChanged::OldFactorKept,
        }
    }

    /// After step 2 of a change away from a T0 kind: its locator goes.
    pub(super) fn remove_the_old_locator(
        &self,
        lock: &mut ProfileLock,
        old_kind: u8,
    ) -> KindChanged {
        match self.files.remove(Self::locator_target(lock, old_kind)) {
            Ok(()) => KindChanged::Complete,
            Err(_) => KindChanged::OldFactorKept,
        }
    }

    /// After a successful unlock: removes the locators of every kind but the
    /// stored key file's (left by a crash during a kind change, ADR 0008
    /// section 2.10). The token must name the stored wrapped root key, re-read
    /// here: the wrap its unlock opened, or the raised wrap stored after it
    /// (PS-247, PS-841). A token of another kind or of another key file
    /// removes nothing; nor does one from before a re-wrap. `lock` must be
    /// the lock of this database (see the module documentation): no kind
    /// change runs while the locators are removed.
    ///
    /// A stray locator of kind `0x10` (under a header of another kind) names an
    /// item: its name is listed with origin `0x02` first, and the file goes only
    /// after that write returned; a name that cannot be listed keeps the file,
    /// and an unusable locator is not listed and stays (holder SL-HOLD-PS843-r2
    /// 2/6 W4). The item goes at the next [`KeyFiles::clean_up_attempts`]; this
    /// asks the credential store nothing. Every stray is tried, and the first
    /// failure is returned after the last.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before anything is read, when
    /// `lock` is not the lock of this database;
    /// [`KeyFileError::UnlockTokenMismatch`] before any write or removal when the
    /// token does not name the stored wrap, the errors of
    /// [`KeyFiles::read_for_unlock`]; after every stray was tried, the first of
    /// the listing errors ([`KeyFileError::LocatorUnusable`],
    /// [`KeyFileError::AttemptListFull`], [`KeyFileError::AttemptListMalformed`]) or
    /// [`StoreError::Io`].
    pub fn remove_other_locators(
        &self,
        lock: &mut ProfileLock,
        unlocked: UnlockedKind,
    ) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        let (current, _) = self.read_for_unlock()?;
        if !unlocked.names(&current.root_key) {
            return Err(StoreError::KeyFile(KeyFileError::UnlockTokenMismatch));
        }
        let kind = current.factor_kind();
        let mut first_failure = None;
        if kind != T1_KIND
            && let Err(failure) = self.list_then_remove_the_stray_t1_locator(lock)
        {
            first_failure.get_or_insert(failure);
        }
        for other in KINDS_WITH_A_LOCATOR
            .into_iter()
            .filter(|other| *other != kind && *other != T1_KIND)
        {
            if let Err(failure) = self.files.remove(Self::locator_target(lock, other)) {
                first_failure.get_or_insert(failure.into());
            }
        }
        first_failure.map_or(Ok(()), Err)
    }

    /// The stray locator of kind `0x10`: listed, then removed only on
    /// [`StrayT1::Listed`]; nothing to do when there is none.
    fn list_then_remove_the_stray_t1_locator(
        &self,
        lock: &mut ProfileLock,
    ) -> Result<(), StoreError> {
        match self.list_the_stray_t1_name(lock)? {
            StrayT1::Listed => Ok(self.files.remove(Self::locator_target(lock, T1_KIND))?),
            StrayT1::Absent => Ok(()),
        }
    }
}
