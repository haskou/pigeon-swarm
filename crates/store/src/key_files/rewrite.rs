// SPDX-License-Identifier: AGPL-3.0-only
//! The operations that change a profile's key files after creation (ADR 0008
//! sections 2.9 and 2.10): the re-wrap of the root key, the kind change, and
//! the removal of the locators a crash left behind. Split from the parent
//! module so each file has one responsibility (card PS-851); reading and
//! creating the files stay in the parent.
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
//!   [`StoreError::LockOfAnotherDatabase`] and no file operation;
//! - the exclusive borrow outlives the call, so the lock cannot be dropped
//!   while a rewrite runs, and one lock cannot serve two rewrites at once in
//!   this process; another handle or process cannot hold a second lock of
//!   the database (`flock`), so a kind change, a re-wrap and a locator removal
//!   never interleave. Without that, a re-wrap that read kind K, then a kind
//!   change from K, then the re-wrap's write would leave a key file of kind K
//!   whose locator the kind change removed (SL-PS842H follow-up, MEDIUM);
//! - a lock cannot be forged: `ProfileLock::acquire` is its only constructor.

use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::profile_lock::ProfileLock;

use super::locator::KINDS_WITH_A_LOCATOR;
use super::{KIND_NONE, KeyFile, KeyFiles, Locator, check_pair};
use crate::error::StoreError;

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
    /// [`StoreError::LockOfAnotherDatabase`] before anything is read, when
    /// `lock` is not the lock of this database; [`StoreError::KindMismatch`]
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
            return Err(StoreError::KindMismatch);
        }
        let replaced = KeyFile {
            root_key: root_key.clone(),
            database_key: current.database_key,
        };
        self.files
            .write_atomically(&self.key_file_path(), &replaced.encode())?;
        Ok(())
    }

    /// An explicit kind change (ADR 0008 section 2.9 rule 3), in the order of
    /// section 2.10: new locator, new key file, then the old locator removed.
    /// As in [`KeyFiles::replace_root_key`], only the wrapped root key is
    /// given; the stored database key is carried over unchanged. `lock` must
    /// be the lock of this database (see the module documentation).
    ///
    /// # Errors
    ///
    /// [`StoreError::LockOfAnotherDatabase`] before anything is read, when
    /// `lock` is not the lock of this database; [`StoreError::KindMismatch`]
    /// when `root_key` and `new_locator` disagree or the kind does not change,
    /// and [`StoreError::Io`] from any step; the files then still open under
    /// one kind (the old one before step 2 completes, the new one after).
    pub fn change_kind(
        &self,
        lock: &mut ProfileLock,
        root_key: &WrappedRootKey,
        new_locator: Option<&Locator>,
    ) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        let (current, _) = self.read_for_unlock()?;
        let old_kind = current.factor_kind();
        let key_file = KeyFile {
            root_key: root_key.clone(),
            database_key: current.database_key,
        };
        if old_kind == key_file.factor_kind() {
            return Err(StoreError::KindMismatch);
        }
        check_pair(&key_file, new_locator)?;
        if let Some(locator) = new_locator {
            self.files
                .write_atomically(&self.locator_path(locator.kind()), &locator.encode())?;
        }
        self.files
            .write_atomically(&self.key_file_path(), &key_file.encode())?;
        if old_kind != KIND_NONE {
            self.files.remove(&self.locator_path(old_kind))?;
        }
        Ok(())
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
    /// # Errors
    ///
    /// [`StoreError::LockOfAnotherDatabase`] before anything is read, when
    /// `lock` is not the lock of this database;
    /// [`StoreError::UnlockTokenMismatch`] before any removal when the token
    /// does not name the stored wrap, the errors of
    /// [`KeyFiles::read_for_unlock`], or [`StoreError::Io`].
    pub fn remove_other_locators(
        &self,
        lock: &mut ProfileLock,
        unlocked: UnlockedKind,
    ) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        let (current, _) = self.read_for_unlock()?;
        if !unlocked.names(&current.root_key) {
            return Err(StoreError::UnlockTokenMismatch);
        }
        let kind = current.factor_kind();
        for other in KINDS_WITH_A_LOCATOR
            .into_iter()
            .filter(|other| *other != kind)
        {
            self.files.remove(&self.locator_path(other))?;
        }
        Ok(())
    }

    /// The first step of every rewrite: `lock` is the lock of this database,
    /// or nothing is read, written or removed. Only paths are compared, with
    /// no file operation through [`super::FileSystem`] (SL-PS842H).
    fn refuse_the_lock_of_another_database(&self, lock: &ProfileLock) -> Result<(), StoreError> {
        if lock.is_lock_of(&self.database) {
            Ok(())
        } else {
            Err(StoreError::LockOfAnotherDatabase)
        }
    }
}
