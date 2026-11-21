// SPDX-License-Identifier: AGPL-3.0-only
//! The seed a profile keeps (card PS-826, SL-PS817 GAP): sealed under the root
//! key inside `SQLCipher` (spec §3.4 invariant 2), so a profile reopens with
//! the password alone and builds its `Account` without the user typing the
//! seed again.
//!
//! One construction for every kind of profile: [`bind_with_seed`] seals the
//! seed (`SealedSeed::seal`) and writes it with the account binding in **one**
//! transaction (`account_binding::bind_with_sealed_seed`). A new profile and
//! the profile of a recovery call it while their database is staged
//! (`device_id::create_database_as`); the activation of a linked device (ADR
//! 0025 section 2.8.5) calls it in its staged database too.
//!
//! Opening ([`SeedSource`]):
//! - with the password only ([`Profile::open`]): the stored seed is opened
//!   with the root key and checked against the stored binding
//!   (`SealedSeed::open`); a profile made before PS-826 has no sealed seed and
//!   is refused with [`ProfileError::SeedNotStored`], nothing written;
//! - with a seed from the caller (recovery, the legacy entries): the seed must
//!   name the bound account, and the stored seed must open for it. A profile
//!   with no sealed seed yet is **migrated**: this open seals the caller's seed
//!   with the binding in one transaction, so the next open needs the password
//!   only.
//!
//! The opened seed is never held by the [`Profile`]: [`Profile::stored_seed`]
//! opens it again for each use, so the root key stays the only secret the
//! profile keeps in memory for it.

use std::path::Path;

use pigeon_core::account::{Account, seed_account_keys};
use pigeon_crypto::{
    account::AccountId, error::CryptoError, local_protection::RootKey,
    local_protection::seed_wrap::SealedSeed, seed::Seed,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    account_binding,
    database::Database,
    error::{IdentityError, KeyFileError, StoreError},
    key_files::PlatformFiles,
};

use super::{
    Environment, HeldLock, OpenMode, Profile, ProfileError, environment::DraftEnvironment,
};
use crate::device_account::DeviceAccount;

/// Where an open takes the seed from.
#[derive(Clone, Copy)]
pub(crate) enum SeedSource<'a> {
    /// The caller holds the seed (creation, recovery, the legacy entries). It
    /// must name the account the profile is bound to.
    Caller(&'a Seed),
    /// The profile's own sealed seed: the password-only open.
    Stored,
}

impl<'a> SeedSource<'a> {
    /// The caller's seed, if this open was given one.
    pub(super) const fn caller(self) -> Option<&'a Seed> {
        match self {
            Self::Caller(seed) => Some(seed),
            Self::Stored => None,
        }
    }
}

impl Profile {
    /// Opens the profile whose database is `database_path` with the password
    /// alone (PS-826): the seed comes from the profile, sealed under its root
    /// key, and is checked against the stored account binding before anything
    /// else of the profile is read. Nothing is created: a path without a
    /// profile is [`KeyFileError::NoProfile`].
    ///
    /// Argon2id runs for about a second and uses 256 MiB or more, so call this
    /// before the async runtime is busy, or on a blocking thread.
    ///
    /// # Errors
    /// [`ProfileError::Protection`] with `WrongPasswordOrFactor` for a wrong
    /// password or an edited sealed seed, and with
    /// `Malformed` for a sealed seed that is not a seed of the bound account;
    /// [`ProfileError::SeedNotStored`] for a profile made before PS-826 (open it
    /// once with its seed, which seals it); [`ProfileError::ListingUnconfirmed`]
    /// for the profile of an unfinished recovery; the errors of
    /// [`Profile::open_or_create`] for the key file, the database and the lock.
    pub fn open(database_path: &Path, password: &[u8]) -> Result<Self, ProfileError> {
        Self::open_existing_in(database_path, password, &DraftEnvironment::for_open())
    }

    /// As [`Profile::open`], in `environment`: the profile is opened, and keeps
    /// every later read and write of its key files, at the Argon2id cost of
    /// `environment` ([`DraftEnvironment::with_kdf_cost`]). [`Profile::open`]
    /// is this call with [`DraftEnvironment::for_open`]; a product build has no
    /// other cost to give, and a test file passes the test cost of
    /// `pigeon-crypto`.
    ///
    /// # Errors
    /// As [`Profile::open`], and as [`Profile::open_or_create_in`] for a key
    /// file written at the test cost.
    pub fn open_existing_in(
        database_path: &Path,
        password: &[u8],
        environment: &DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_from(
            super::error::take_the_lock(database_path)?,
            (database_path, password),
            SeedSource::Stored,
            (None, OpenMode::OpenExisting),
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// As [`Profile::open`], handed the profile lock of `database_path` that
    /// the caller already holds, instead of taking it: the activation of a new
    /// device holds it from before it writes the profile, and the opened
    /// profile keeps it, so no other handle takes it in between (card PS-866,
    /// holder decision SL-HOLD865, finding E7).
    ///
    /// The unit tests of this crate call this form; the activation passes the
    /// environment of its draft to [`Profile::open_with_lock_in`].
    ///
    /// # Errors
    /// [`KeyFileError::LockOfAnotherDatabase`] (as [`ProfileError::Store`])
    /// before any file of the profile is read, when `lock` is not the lock of
    /// `database_path`; otherwise as [`Profile::open`].
    #[cfg(test)]
    pub(crate) fn open_with_lock(
        database_path: &Path,
        password: &[u8],
        lock: ProfileLock,
    ) -> Result<Self, ProfileError> {
        Self::open_with_lock_in(database_path, password, lock, &Environment::for_open())
    }

    /// As [`Profile::open_with_lock`], in `environment`: the activation of a
    /// new device opens the profile its draft wrote in the environment of the
    /// draft, so the profile keeps the Argon2id cost its key file was written
    /// at.
    ///
    /// # Errors
    /// As [`Profile::open_with_lock`].
    pub(crate) fn open_with_lock_in(
        database_path: &Path,
        password: &[u8],
        lock: ProfileLock,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        if !lock.is_lock_of(database_path) {
            return Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase).into());
        }
        Self::open_from(
            HeldLock::Held(lock),
            (database_path, password),
            SeedSource::Stored,
            (None, OpenMode::OpenExisting),
            &PlatformFiles,
            environment,
        )
    }

    /// The seed this profile keeps, opened with its root key and checked
    /// against its account binding. A new zeroizing `Seed` at every call.
    ///
    /// # Errors
    /// As [`Profile::open`] for the sealed seed.
    pub(crate) fn stored_seed(&self) -> Result<Seed, ProfileError> {
        open_stored(&self.database, &self.root_key)
    }

    /// Checks that `account_id` is the account this profile is bound to. Reads
    /// the binding and never writes it: every open binds the profile (and
    /// stores its sealed seed) before a `Profile` exists.
    ///
    /// # Errors
    /// [`ProfileError::AccountMismatch`] for another account;
    /// [`ProfileError::Store`] when the binding cannot be read or is missing.
    pub(crate) fn check_account(&self, account_id: &AccountId) -> Result<(), ProfileError> {
        check_bound(&self.database, account_id).map_err(account_error)
    }

    /// The account of this device from the seed the profile keeps: no seed
    /// from the caller. The device id and the registration id are the
    /// profile's, so every bundle, session and first message of the account
    /// carries them.
    ///
    /// # Errors
    /// As [`Profile::open`] for the sealed seed.
    pub(crate) fn stored_account(&self) -> Result<Account, ProfileError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one open of the stored seed, for the account of a profile"
        )]
        let seed = self.stored_seed()?;
        Ok(Account::for_device(
            seed,
            self.device_id,
            self.device.registration_id(),
        ))
    }

    /// The handle of the account of this device, for a front end: it names the
    /// account and the device and can be given to the operations of this crate
    /// that sign, but it gives no key, no seed and no core account out (spec
    /// section 3.2, "Revoking a device": the gate is in the SDK operation, so
    /// no front end holds what signs without it).
    ///
    /// # Errors
    /// As [`Profile::open`] for the sealed seed.
    pub fn device_account(&self) -> Result<DeviceAccount, ProfileError> {
        self.stored_account().map(DeviceAccount::of)
    }
}

/// The account step of every open, before the device state is read (PS-411,
/// PS-417): see the module documentation. Returns the account id of the
/// profile, which the profile keeps for as long as it is open.
///
/// # Errors
/// [`ProfileError::AccountMismatch`] for a caller seed of another account;
/// the errors of [`open_stored`].
pub(super) fn check_open_account(
    database: &Database,
    root_key: &RootKey,
    source: SeedSource<'_>,
) -> Result<AccountId, ProfileError> {
    match source {
        SeedSource::Caller(seed) => {
            check_or_store(database, root_key, seed)?;
            Ok(account_of(seed)?)
        }
        SeedSource::Stored => Ok(account_of(&open_stored(database, root_key)?)?),
    }
}

/// Seals `seed` under `root_key` and stores it with the account binding, in one
/// transaction (`account_binding::bind_with_sealed_seed`). A profile that holds
/// a sealed seed already keeps it.
///
/// # Errors
/// [`IdentityError::AccountMismatch`] when the profile is bound to another
/// account, nothing stored; [`StoreError::Protection`] and
/// [`StoreError::Crypto`] (unreachable in practice); [`StoreError::Sqlite`].
pub(crate) fn bind_with_seed(
    database: &Database,
    root_key: &RootKey,
    seed: &Seed,
) -> Result<(), StoreError> {
    let account_id = account_of(seed)?;
    let sealed = SealedSeed::seal(seed, root_key)?;
    account_binding::bind_with_sealed_seed(database, &account_id, &sealed)
}

/// Checks that `seed` names the account the profile in `database` is bound to.
///
/// # Errors
/// [`IdentityError::AccountMismatch`] for another account;
/// [`IdentityError::AccountRecordMalformed`] for a profile without a binding.
pub(super) fn check_bound_to(database: &Database, seed: &Seed) -> Result<(), StoreError> {
    check_bound(database, &account_of(seed)?)
}

/// Checks that `account_id` is the stored binding of the profile in
/// `database`, without writing one: every reader of the profile's own records
/// checks the caller's account this way (SL-PS826 LOW 1).
pub(in crate::profile) fn check_bound(
    database: &Database,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    let bound = account_binding::stored_account(database)?
        .ok_or(StoreError::Identity(IdentityError::AccountRecordMalformed))?;
    if &bound == account_id.as_bytes() {
        Ok(())
    } else {
        Err(StoreError::Identity(IdentityError::AccountMismatch))
    }
}

/// Opens the sealed seed of the profile in `database` for its stored binding.
///
/// # Errors
/// [`ProfileError::SeedNotStored`] for a profile with no binding or no sealed
/// seed; [`ProfileError::Protection`] when it does not open; the store errors
/// of a malformed record.
pub(super) fn open_stored(database: &Database, root_key: &RootKey) -> Result<Seed, ProfileError> {
    let bound = account_binding::stored_account(database)?.ok_or(ProfileError::SeedNotStored)?;
    let sealed = account_binding::sealed_seed(database)?.ok_or(ProfileError::SeedNotStored)?;
    Ok(sealed.open(root_key, &bound)?)
}

/// A caller's seed: it must name the bound account; then the stored seed must
/// open for it, or, for a profile with none yet, is sealed and stored now.
fn check_or_store(
    database: &Database,
    root_key: &RootKey,
    seed: &Seed,
) -> Result<(), ProfileError> {
    if account_binding::sealed_seed(database)?.is_none() {
        return bind_with_seed(database, root_key, seed).map_err(account_error);
    }
    check_bound_to(database, seed).map_err(account_error)?;
    open_stored(database, root_key).map(drop)
}

/// The account id of `seed` (ADR 0001 section 2.9): the one of both its keys,
/// from `seed_account_keys`. A failed derivation is `CryptoError::Internal`,
/// the error a seed key derivation has; the signer never refuses one seed's pair.
fn account_of(seed: &Seed) -> Result<AccountId, StoreError> {
    let keys = seed_account_keys(seed).map_err(|_| CryptoError::Internal)?;
    Ok(*keys.account_id())
}

/// The binding refusal as the profile error the callers match on.
fn account_error(error: StoreError) -> ProfileError {
    match error {
        StoreError::Identity(IdentityError::AccountMismatch) => ProfileError::AccountMismatch,
        other => other.into(),
    }
}
