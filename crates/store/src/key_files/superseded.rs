// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 names whose locator goes (ADR 0008 section 2.10, "Superseded names").
//!
//! When a locator of kind `0x10` stops opening the profile (a crash stray under
//! another header kind, the old locator of a change away from T1, or one left with
//! no key file by a removal, a clearing or a crashed creation), its credential
//! store item is not removed here: its name is listed in the attempt list with
//! origin `0x02` (a `0x01` entry is rewritten to `0x02`, spec section 3.15.7,
//! Remove anyway), and only after that durable write returned does the locator
//! file go; the item goes through `KeyFiles::clean_up_attempts`. So each T1 name
//! whose item may exist is always on the disk, in the list or in a locator file.
//!
//! The name listed is exactly the payload of this profile's own `0x10` locator,
//! read under the lock: [`SupersededName`] has one constructor, visible here only,
//! called by the one private core `KeyFiles::list_the_t1_locator_name`, which reads
//! the key file and the locator itself; its two entries take no name (signatures
//! pinned below). `FileSystem::record_superseded_name` takes it by value with no
//! default, so a double can only pass it on to `PlatformFiles` (the one store
//! caller of the platform writer) or fail it; the platform writer is banned in
//! every other crate by its `clippy.toml`. A move onto T1
//! ([`KeyFiles::change_kind_to_t1`]) writes a locator that names a
//! `RecordedAttempt`, so no T1 locator exists without a record, and it lists a
//! stale `0x10` locator before it overwrites it.

use pigeon_crypto::local_protection::factor_kind_is_none;
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;
use pigeon_platform::key_files::{ReadError, RecordAttemptError, SiblingFile};
use pigeon_platform::keystore::KeyLocator;
use pigeon_platform::profile_lock::ProfileLock;

use super::attempts::T1_KIND;
use super::rewrite::KindChanged;
use super::{KEY_FILE_MAX_LEN, KeyFile, KeyFiles, LOCATOR_MAX_LEN, Locator, check_pair};
use crate::error::{KeyFileError, StoreError};

/// The name of a T1 item whose locator is about to go, as read from this
/// profile's locator of kind `0x10`: the one thing `FileSystem::record_superseded_name` takes.
///
/// It has a private field and no `Clone`, `Copy`, `Default` or `Debug`: no other
/// code, test or crate can make one (no public constructor, no test mint), copy
/// one or show one. Not a secret: an item name holds no profile data.
pub struct SupersededName {
    name: KeyLocator,
}

impl SupersededName {
    /// The superseded `name`. Visible in this module alone: its one caller is
    /// `KeyFiles::list_the_t1_locator_name`, with the payload it read.
    pub(in crate::key_files::superseded) const fn new(name: KeyLocator) -> Self {
        Self { name }
    }

    /// The name, for `PlatformFiles` to hand to the platform writer.
    pub(in crate::key_files) const fn name(&self) -> &KeyLocator {
        &self.name
    }
}

/// What the helper found in the locator of kind `0x10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StrayT1 {
    /// No locator of kind `0x10`: nothing to list.
    Absent,
    /// Its name is durably listed with origin `0x02`: the file may go.
    Listed,
}

/// What the key file must be for a listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFileExpected {
    /// The key file reads and decodes, and its header kind is not `0x10`: the
    /// stray path.
    OfAnotherKind,
    /// There is no key file at all: a removal or a clearing after the key file
    /// went, or a creation over the leftover of a crashed one.
    Absent,
}

/// The signatures of the two entries of the one minting site, pinned: each takes
/// the lock and no name. A name parameter added to either does not compile here.
const _: fn(&KeyFiles<'static>, &mut ProfileLock) -> Result<StrayT1, StoreError> =
    KeyFiles::list_the_stray_t1_name;
const _: fn(&KeyFiles<'static>, &mut ProfileLock) -> Result<StrayT1, StoreError> =
    KeyFiles::list_the_t1_name_without_a_key_file;

impl KeyFiles<'_> {
    /// Lists the name of this profile's locator of kind `0x10` with origin `0x02`.
    /// Call it only after the public method checked the lock (and the unlock
    /// token where there is one).
    ///
    /// The precondition is checked here, on the disk: the key file reads and
    /// decodes and its header kind is not `0x10`, so the locator is not the live
    /// one. Then the locator of kind `0x10`: none is [`StrayT1::Absent`]; one that
    /// is above 4096 bytes, of another version or inner kind, or has an empty
    /// payload is unusable and nothing is written; one that decodes mints the
    /// [`SupersededName`] of exactly its payload, which the port lists.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::NoProfile`], [`KeyFileError::KeyFileMalformed`], the version
    /// errors of the key file, or [`StoreError::Io`] when the key file is missing,
    /// unreadable or does not decode; [`KeyFileError::KindMismatch`] when its header
    /// kind is `0x10`; [`KeyFileError::LocatorUnusable`] for an unusable locator;
    /// [`KeyFileError::AttemptListFull`], [`KeyFileError::AttemptListMalformed`] or
    /// [`StoreError::Io`] when the name cannot be listed. Nothing is written on any
    /// error, and the locator file stays.
    pub(super) fn list_the_stray_t1_name(
        &self,
        lock: &mut ProfileLock,
    ) -> Result<StrayT1, StoreError> {
        self.list_the_t1_locator_name(lock, KeyFileExpected::OfAnotherKind)
    }

    /// Lists the name of this profile's locator of kind `0x10` when there is no
    /// key file. Its only callers are `remove_profile` and `clear_incomplete_creation`
    /// once their key file is gone, and `record_attempt` and `create_t1` over the
    /// leftover of a crashed creation. Call it only after the public method checked
    /// the lock.
    ///
    /// The key file is read with its cap: only its absence goes on; a key file that
    /// is there, whatever its bytes, is [`KeyFileError::AlreadyExists`]. Then the
    /// locator of kind `0x10` as in [`KeyFiles::list_the_stray_t1_name`], whose name
    /// is listed with origin `0x02` through the same writer: a name listed with
    /// `0x01` is rewritten in place, so a `0x01` entry that no locator of kind `0x10`
    /// names never protected a durable wrap (spec section 3.15.7, Remove anyway).
    ///
    /// # Errors
    ///
    /// [`KeyFileError::AlreadyExists`] when a key file is there;
    /// [`StoreError::Io`] when the key file, the locator or the list cannot be read;
    /// [`KeyFileError::LocatorUnusable`] for an unusable locator;
    /// [`KeyFileError::AttemptListFull`], [`KeyFileError::AttemptListMalformed`] or
    /// [`StoreError::Io`] when the name cannot be listed. Nothing is written on any
    /// error, and the locator file stays.
    pub(super) fn list_the_t1_name_without_a_key_file(
        &self,
        lock: &mut ProfileLock,
    ) -> Result<StrayT1, StoreError> {
        self.list_the_t1_locator_name(lock, KeyFileExpected::Absent)
    }

    /// The one minting site of [`SupersededName`]: the checks of `expected` on the
    /// key file, the locator of kind `0x10`, then the listing of exactly its
    /// payload.
    fn list_the_t1_locator_name(
        &self,
        lock: &mut ProfileLock,
        expected: KeyFileExpected,
    ) -> Result<StrayT1, StoreError> {
        match expected {
            KeyFileExpected::OfAnotherKind => {
                if self.read_key_file()?.factor_kind() == T1_KIND {
                    return Err(StoreError::KeyFile(KeyFileError::KindMismatch));
                }
            }
            KeyFileExpected::Absent => self.refuse_a_key_file_that_is_there()?,
        }
        let Some(locator) = self.read_the_t1_locator()? else {
            return Ok(StrayT1::Absent);
        };
        let name = KeyLocator::new(locator.payload().to_vec());
        self.files
            .record_superseded_name(
                lock.sibling_target(SiblingFile::AttemptList),
                SupersededName::new(name),
            )
            .map_err(store_error_of)?;
        Ok(StrayT1::Listed)
    }

    /// The locator of kind `0x10`, read with its cap and decoded strictly: `None`
    /// when there is no file. Reads only; the removal, the record and the listing
    /// share it.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LocatorUnusable`] for a file above 4096 bytes, of another
    /// version or inner kind, or with an empty payload (it names no item; ADR 0008
    /// section 2.10, an unusable locator deletes nothing); [`StoreError::Io`] when
    /// it cannot be read.
    pub(super) fn read_the_t1_locator(&self) -> Result<Option<Locator>, StoreError> {
        let bytes = match self
            .files
            .read_bounded(&self.locator_path(T1_KIND), LOCATOR_MAX_LEN)
        {
            Ok(bytes) => bytes,
            Err(ReadError::NotFound) => return Ok(None),
            Err(ReadError::TooLarge) => {
                return Err(StoreError::KeyFile(KeyFileError::LocatorUnusable));
            }
            Err(ReadError::Io(error)) => return Err(error.into()),
        };
        let locator = Locator::decode(T1_KIND, &bytes)?;
        if locator.payload().is_empty() {
            return Err(StoreError::KeyFile(KeyFileError::LocatorUnusable));
        }
        Ok(Some(locator))
    }

    /// Only the absence of the key file goes on: a key file that is there, of any
    /// bytes or size, is [`KeyFileError::AlreadyExists`].
    fn refuse_a_key_file_that_is_there(&self) -> Result<(), StoreError> {
        match self
            .files
            .read_bounded(&self.key_file_path(), KEY_FILE_MAX_LEN)
        {
            Err(ReadError::NotFound) => Ok(()),
            Ok(_) | Err(ReadError::TooLarge) => {
                Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
            }
            Err(ReadError::Io(error)) => Err(error.into()),
        }
    }

    /// The move onto T1 from `rewrap`: the token form of [`KeyFiles::change_kind`],
    /// which refuses a bare locator of kind `0x10`. The new locator holds the name
    /// of the token's attempt, written under the lock that attempt holds.
    ///
    /// `rewrap` wraps this profile's **existing** root key, made by
    /// `rewrap_onto_os_keychain` after the password opened its current wrap and its
    /// root key opened its database key. It is written only over the key file it
    /// was checked against: the stored wrapped root key must be byte-equal to
    /// [`ExistingRootKeyT1Wrap::replaced`] (the password was proven against this
    /// file, and no rewrite came in between) and the stored wrapped database key to
    /// [`ExistingRootKeyT1Wrap::database_key`] (the root key is this profile's, so
    /// the database key, carried over unchanged, still opens). Both are fixed,
    /// strictly decoded encodings, compared whole.
    ///
    /// Before step 1, with nothing written, in order: the lock, the locator cap of
    /// the name, the stored key file (not of kind `0x10`: the same kind is
    /// [`KeyFiles::replace_root_key`]), the binding above, the new wrap of kind
    /// `0x10`, the list re-read (the name must still be listed), then a stale `0x10`
    /// locator (of a crash, under the old header) is listed with origin `0x02`,
    /// which is the slot check of the list.
    /// Step 1 writes the locator, step 2 the key file: the commit. After it no error
    /// is answered: a failed removal of the old locator is
    /// [`KindChanged::OldFactorKept`]; a failed drop of the entry, and the stale
    /// item, are left to the next clean-up. The token's current wrap is password
    /// only, so no old locator is left today; the removal serves a later re-wrap
    /// from another kind.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before any file operation;
    /// [`KeyFileError::LocatorUnusable`] for a name above the locator cap; the errors
    /// of [`KeyFiles::read_for_unlock`]; [`KeyFileError::KindMismatch`] when the
    /// stored kind is `0x10`; [`KeyFileError::WrapOfAnotherKeyFile`] when the stored
    /// wrapped root key or wrapped database key differs from the ones `rewrap` was
    /// checked against; [`KeyFileError::AttemptNotListed`] or
    /// [`KeyFileError::AttemptListMalformed`]; the errors of the stale listing
    /// ([`KeyFileError::LocatorUnusable`], [`KeyFileError::AttemptListFull`],
    /// [`KeyFileError::AttemptListMalformed`], [`StoreError::Io`]); [`StoreError::Io`]
    /// from step 1 or 2, the files then still open under the old kind. The entry
    /// stays listed after every error.
    pub fn change_kind_to_t1(
        &self,
        rewrap: ExistingRootKeyT1Wrap<'_>,
    ) -> Result<KindChanged, StoreError> {
        let new_wrap = rewrap.wrap().clone();
        let replaced = rewrap.replaced().to_bytes();
        let checked_database_key = rewrap.database_key().to_bytes();
        let mut attempt = rewrap.into_attempt();
        let name = attempt.locator().clone();
        let lock = attempt.lock_mut();
        self.refuse_the_lock_of_another_database(lock)?;
        let locator = Locator::new(T1_KIND, name.bytes().to_vec())?;
        let (current, _) = self.read_for_unlock()?;
        let old_kind = current.factor_kind();
        if old_kind == T1_KIND {
            return Err(StoreError::KeyFile(KeyFileError::KindMismatch));
        }
        if current.root_key.to_bytes() != replaced
            || current.database_key.to_bytes() != checked_database_key
        {
            return Err(StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile));
        }
        let key_file = KeyFile {
            root_key: new_wrap,
            database_key: current.database_key,
        };
        check_pair(&key_file, Some(&locator))?;
        let listed = self
            .read_attempt_list()?
            .is_some_and(|list| list.lists(&name));
        if !listed {
            return Err(StoreError::KeyFile(KeyFileError::AttemptNotListed));
        }
        self.list_the_stray_t1_name(lock)?;
        self.files
            .write_atomically(Self::locator_target(lock, T1_KIND), &locator.encode())?;
        self.files
            .write_atomically(Self::key_file_target(lock), &key_file.encode())?;
        // The key file is the commit: from here on, no error.
        let outcome = if factor_kind_is_none(old_kind) {
            KindChanged::Complete
        } else {
            self.remove_the_old_locator(lock, old_kind)
        };
        // A failed drop leaves an entry the live locator holds: the next clean-up
        // drops it with no call.
        let _ = self.files.retire_attempts(
            lock.sibling_target(SiblingFile::AttemptList),
            std::slice::from_ref(&name),
        );
        Ok(outcome)
    }

    /// The key file as stored, read and decoded with its cap.
    fn read_key_file(&self) -> Result<KeyFile, StoreError> {
        match self
            .files
            .read_bounded(&self.key_file_path(), KEY_FILE_MAX_LEN)
        {
            Ok(bytes) => KeyFile::decode(&bytes, self.kdf_cost),
            Err(ReadError::NotFound) => Err(StoreError::KeyFile(KeyFileError::NoProfile)),
            Err(ReadError::TooLarge) => Err(StoreError::KeyFile(KeyFileError::KeyFileMalformed)),
            Err(ReadError::Io(error)) => Err(error.into()),
        }
    }
}

/// The store error of a refused listing. `Duplicate` never comes from the
/// superseded writer (a listed name is its `Ok`); it keeps the class of
/// `KeyFiles::record_attempt` so the match stays exhaustive.
const fn store_error_of(error: RecordAttemptError) -> StoreError {
    match error {
        RecordAttemptError::Full => StoreError::KeyFile(KeyFileError::AttemptListFull),
        RecordAttemptError::Malformed => StoreError::KeyFile(KeyFileError::AttemptListMalformed),
        RecordAttemptError::Duplicate => StoreError::KeyFile(KeyFileError::AttemptAlreadyListed),
        RecordAttemptError::WrongTarget => StoreError::Io(std::io::ErrorKind::InvalidInput),
        RecordAttemptError::Io(kind) => StoreError::Io(kind),
    }
}
