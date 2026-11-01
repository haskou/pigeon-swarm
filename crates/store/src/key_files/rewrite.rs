// SPDX-License-Identifier: AGPL-3.0-only
//! The operations that change a profile's key files after creation (ADR 0008
//! sections 2.9 and 2.10): the re-wrap of the root key, the kind change, and
//! the removal of the locators a crash left behind. Split from the parent
//! module so each file has one responsibility (card PS-851); reading and
//! creating the files stay in the parent.

use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};

use super::locator::KINDS_WITH_A_LOCATOR;
use super::{KIND_NONE, KeyFile, KeyFiles, Locator, check_pair};
use crate::error::StoreError;

impl KeyFiles<'_> {
    /// Replaces the wrapped root key when the kind does not change (password
    /// change, raised parameters, floor re-wrap): one atomic write. The stored
    /// wrapped database key is carried over byte for byte; this function
    /// cannot replace or drop it (review SL-R-PS021 finding 4).
    ///
    /// # Errors
    ///
    /// [`StoreError::KindMismatch`] if `root_key` names another kind than the
    /// stored one, the errors of [`KeyFiles::read_for_unlock`], and
    /// [`StoreError::Io`].
    pub fn replace_root_key(&self, root_key: &WrappedRootKey) -> Result<(), StoreError> {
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
    /// given; the stored database key is carried over unchanged.
    ///
    /// # Errors
    ///
    /// [`StoreError::KindMismatch`] when `root_key` and `new_locator` disagree
    /// or the kind does not change, and [`StoreError::Io`] from any step; the
    /// files then still open under one kind (the old one before step 2
    /// completes, the new one after).
    pub fn change_kind(
        &self,
        root_key: &WrappedRootKey,
        new_locator: Option<&Locator>,
    ) -> Result<(), StoreError> {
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
    /// removes nothing; nor does one from before a re-wrap.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnlockTokenMismatch`] before any removal when the token
    /// does not name the stored wrap, the errors of
    /// [`KeyFiles::read_for_unlock`], or [`StoreError::Io`].
    pub fn remove_other_locators(&self, unlocked: UnlockedKind) -> Result<(), StoreError> {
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
}
