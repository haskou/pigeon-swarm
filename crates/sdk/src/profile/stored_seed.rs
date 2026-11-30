// SPDX-License-Identifier: AGPL-3.0-only
//! The seed a profile keeps (spec section 3.13.10, A27): sealed under the root
//! key inside `SQLCipher` (spec section 3.4 invariant 2), so a profile reopens
//! with the password alone. [`bind_with_seed`] seals the seed and writes it
//! with the account binding in one transaction while the database is staged (a
//! new profile, a recovery, the activation of a linked device; ADR 0025 section
//! 2.8.5). Opening never writes the seed: a profile without its binding or
//! sealed seed is refused with `RecordMissing`. The stored seed is opened with
//! the root key and checked against the binding; a caller's seed must name the
//! bound account. The profile never holds the opened seed:
//! [`Profile::stored_seed`] opens it for each use.

use pigeon_core::account::{Account, seed_account_keys};
use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    error::CryptoError,
    local_protection::RootKey,
    local_protection::seed_wrap::SealedSeed,
    seed::Seed,
};
use pigeon_store::{
    account_binding,
    database::Database,
    error::{IdentityError, StoreError},
};

use super::{Profile, ProfileError};
use crate::device_account::DeviceAccount;

/// Where an open takes the seed from.
#[derive(Clone, Copy)]
pub(crate) enum SeedSource<'a> {
    /// The caller holds the seed (open or create, recovery). It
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
    /// The seed this profile keeps, opened with its root key and checked
    /// against its account binding. A new zeroizing `Seed` at every call.
    /// Errors: As [`Profile::open_existing_in`] for the sealed seed.
    pub(crate) fn stored_seed(&self) -> Result<Seed, ProfileError> {
        open_stored(&self.database, &self.root_key)
    }

    /// Checks that `account_id` is the account this profile is bound to; reads
    /// the binding, never writes it (every profile is bound at creation).
    /// Errors: [`ProfileError::AccountMismatch`], [`ProfileError::Store`] for a
    /// missing binding.
    pub(crate) fn check_account(&self, account_id: &AccountId) -> Result<(), ProfileError> {
        check_bound(&self.database, account_id).map_err(account_error)
    }

    /// The account of this device from the kept seed, no seed from the caller;
    /// the device id and registration id are the profile's. Errors as
    /// [`Profile::open_existing_in`] for the sealed seed.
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

    /// The handle of the account of this device, for a front end: it can be
    /// given to the operations that sign but gives no key, seed or core account
    /// out (spec section 3.2, "Revoking a device").
    ///
    /// # Errors
    /// As [`Profile::open_existing_in`] for the sealed seed.
    pub fn device_account(&self) -> Result<DeviceAccount, ProfileError> {
        self.stored_account().map(DeviceAccount::of)
    }
}

/// The account step of every open, before the device state is read (module
/// documentation); returns the account id the profile keeps while open. Errors:
/// `AccountMismatch` for a caller seed of another account, and those of
/// [`open_stored`].
pub(super) fn check_open_account(
    database: &Database,
    root_key: &RootKey,
    source: SeedSource<'_>,
) -> Result<AccountId, ProfileError> {
    match source {
        SeedSource::Caller(seed) => {
            check_caller_seed(database, root_key, seed)?;
            Ok(account_of(seed)?)
        }
        SeedSource::Stored => Ok(account_of(&open_stored(database, root_key)?)?),
    }
}

/// Seals `seed` under `root_key` and stores it with the account binding in one
/// transaction; a profile that holds a sealed seed already keeps it. Errors:
/// `AccountMismatch` for another account (nothing stored), `Protection`,
/// `Sqlite`.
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
/// Errors: [`IdentityError::AccountMismatch`] for another account;
/// [`IdentityError::AccountRecordMalformed`] for a profile without a binding.
pub(super) fn check_bound_to(database: &Database, seed: &Seed) -> Result<(), StoreError> {
    check_bound(database, &account_of(seed)?)
}

/// Checks that `account_id` is the stored binding of the profile in
/// `database`, without writing one: every reader of the profile's own records
/// checks the caller's account this way.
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

/// The binding and the sealed seed of the profile in `database`. Errors:
/// [`ProfileError::RecordMissing`] for a profile with no binding or no sealed
/// seed; the store errors of a malformed record.
fn stored_records(database: &Database) -> Result<([u8; ACCOUNT_ID_LEN], SealedSeed), ProfileError> {
    let bound = account_binding::stored_account(database)?.ok_or(ProfileError::RecordMissing)?;
    let sealed = account_binding::sealed_seed(database)?.ok_or(ProfileError::RecordMissing)?;
    Ok((bound, sealed))
}

/// Opens the sealed seed of the profile in `database` for its stored binding.
/// Errors: [`ProfileError::RecordMissing`] as [`stored_records`];
/// [`ProfileError::Protection`] when it does not open.
pub(super) fn open_stored(database: &Database, root_key: &RootKey) -> Result<Seed, ProfileError> {
    let (bound, sealed) = stored_records(database)?;
    Ok(sealed.open(root_key, &bound)?)
}

/// A caller's seed: the profile must hold its records, `seed` must name the
/// bound account and the stored seed must open for it; writes nothing. Errors,
/// in order: `RecordMissing`, `AccountMismatch`, `Protection`.
fn check_caller_seed(
    database: &Database,
    root_key: &RootKey,
    seed: &Seed,
) -> Result<(), ProfileError> {
    let (bound, sealed) = stored_records(database)?;
    check_bound_to(database, seed).map_err(account_error)?;
    sealed.open(root_key, &bound).map(drop)?;
    Ok(())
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
