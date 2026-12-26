// SPDX-License-Identifier: AGPL-3.0-only
//! Removing the files of a profile under the lock it holds.
//!
//! A profile that is given up (`recovery::discard`), deleted by its device
//! (`own_exit`) or deleted by a recovery whose device was removed
//! (`recovery::removed`) closes its database and hands its own lock to the store's
//! `KeyFiles::remove_profile`: the database, sidecars, key file and every
//! locator go while the lock is held, released after the last removal.
//! Releasing it first would let another process (the desktop client and `pigeon
//! receive` on one profile) take the lock in the gap and lose its files. The T1
//! item goes with the files, after the key file is gone. No public path takes a
//! source; the tests pass a counting double.
//!
//! A profile whose account was never signed is removed on the user's word alone, after a check of
//! its state, its device id and the exact list of its records (ADR 0014 section 2.9.1).

use std::path::Path;

use pigeon_core::account::FIRST_DEVICE_ID;
use pigeon_crypto::kdf::cost::KdfCost;
use pigeon_key_protection::t1_store::T1Store;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles, ProfileRemoved};

use super::{Profile, ProfileError, pending_publication::FirstPublication};

impl Profile {
    /// Removes this profile whole when only the creation of an account wrote it and the account
    /// was never signed (ADR 0014 section 2.9.1): the checks, then [`Profile::remove_files`] with
    /// the key store of this profile. The profile is taken by value, so its lock is held from the
    /// open to the last removal. A refusal writes nothing and closes the profile.
    ///
    /// # Errors
    /// With nothing removed: [`ProfileError::NotNeverSigned`], [`ProfileError::NotOnlyACreation`],
    /// [`ProfileError::StoredRecordMalformed`] or [`ProfileError::Store`] for a record that cannot
    /// be read. Then those of [`Profile::remove_files`].
    pub(crate) fn remove_never_signed(self) -> Result<ProfileRemoved, ProfileError> {
        let source = self.key_store();
        self.remove_never_signed_through(&PlatformFiles, &source)
    }

    /// [`Profile::remove_never_signed`] through `files` and `source`, so a test can watch the
    /// removals.
    pub(super) fn remove_never_signed_through(
        self,
        files: &dyn FileSystem,
        source: &T1Store,
    ) -> Result<ProfileRemoved, ProfileError> {
        self.refuse_unless_never_signed()?;
        self.remove_files(files, source)
    }

    /// The checks of [`Profile::remove_never_signed`], each read from the profile now, never from
    /// what an earlier read said. Reads only.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn refuse_unless_never_signed(&self) -> Result<(), ProfileError> {
        match self.first_publication()? {
            FirstPublication::NotSigned => {}
            FirstPublication::Unconfirmed { .. } | FirstPublication::Confirmed => {
                return Err(ProfileError::NotNeverSigned);
            }
        }
        // Another device than the first never creates an account: this one exists.
        if self.device_id.get() != FIRST_DEVICE_ID {
            return Err(ProfileError::NotOnlyACreation);
        }
        // The strict reader refuses a row that is not the one form of a drawn id.
        let drawn_ids = self.used_prekey_ids()?.len();
        if only_a_creation(&self.database.names_with_prefix("")?, drawn_ids) {
            Ok(())
        } else {
            Err(ProfileError::NotOnlyACreation)
        }
    }

    /// Closes this profile and removes its files through `files` and its T1
    /// item through `source`, in the order of `KeyFiles::remove_profile`, with
    /// the lock this profile holds, released after the last removal. The handle
    /// without the lock (unit tests only) removes nothing and gets
    /// `AlreadyOpen`. A lock that a password change poisoned removes nothing
    /// and gives `LockPoisoned`. A failure comes before the key file went.
    pub(crate) fn remove_files(
        self,
        files: &dyn FileSystem,
        source: &T1Store,
    ) -> Result<ProfileRemoved, ProfileError> {
        let Self {
            signer,
            linking,
            device_id: _,
            account_id: _,
            database_path,
            kdf_cost,
            key_store: _,
            protection: _,
            wall_clock: _,
            timer: _,
            rotation_delay: _,
            outbox_settings: _,
            history_settings: _,
            database,
            admission_in_flight: _,
            events,
            lists_fetched: _,
            intro_answers: _,
            seen_sweep: _,
            contact_sweep: _,
            reading_nodes: _,
            empty_reads: _,
            new_uses: _,
            bundle_on_its_way: _,
            refused_lists: _,
            history_retention_schedule: _,
            contact_device_notices,
            name_changes,
            vault,
            lock,
        } = self;
        // The database is closed first: an open database file cannot be
        // removed on every platform. The lock is not released here.
        drop(database);
        drop((
            signer,
            linking,
            events,
            contact_device_notices,
            name_changes,
            vault,
        ));
        let lock = lock
            .into_inner()
            .map_err(|_| ProfileError::LockPoisoned)?
            .into_profile_lock()?;
        // At the cost the profile was opened at, like every other read of its
        // key files.
        remove_under(lock, &database_path, kdf_cost, files, source)
    }
}

/// The records that the creation of an account writes, all of them and no other (ADR 0014 section
/// 2.9.1). A name that is not here refuses the removal, so a new kind of record is safe without
/// an edit; a name joins only when every creation writes it.
const RECORDS_OF_A_CREATION: [&str; 5] = [
    "account.id.v1",
    "device.id.v1",
    "device.state.v1",
    "profile.format",
    "seed.sealed.v1",
];

/// Whether `names`, every name of a profile, are the records of a creation, each of them, and
/// beside them only the rows of the `drawn_ids` one-time prekey ids that the strict reader
/// counted. Names are unique and the reader refuses a malformed row, so a name that is neither
/// makes the rest longer than the count.
pub(super) fn only_a_creation(names: &[String], drawn_ids: usize) -> bool {
    let of_a_creation = names
        .iter()
        .filter(|name| RECORDS_OF_A_CREATION.contains(&name.as_str()))
        .count();
    of_a_creation == RECORDS_OF_A_CREATION.len() && names.len() - of_a_creation == drawn_ids
}

/// Removes the profile of the closed database at `database_path` under `lock`,
/// its lock, in the order of `KeyFiles::remove_profile`, and releases the lock
/// after the last removal. The one body of every removal of a whole profile: of an
/// open one ([`Profile::remove_files`]) and of a closed one ([`Profile::remove_in`]).
/// A key file that is alone goes by [`Profile::remove_key_file_alone_in`].
///
/// # Errors
/// `ProfileError::Store` as `KeyFiles::remove_profile`.
pub(super) fn remove_under(
    mut lock: ProfileLock,
    database_path: &Path,
    kdf_cost: KdfCost,
    files: &dyn FileSystem,
    source: &T1Store,
) -> Result<ProfileRemoved, ProfileError> {
    let key_files = KeyFiles::with_kdf_cost(database_path, files, kdf_cost)?;
    let removed = source.remove_profile(&key_files, &mut lock)?;
    // Released only now, after the last removal.
    drop(lock);
    Ok(removed)
}
