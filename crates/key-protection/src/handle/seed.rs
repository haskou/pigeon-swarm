// SPDX-License-Identifier: AGPL-3.0-only
//! The seed a profile keeps (spec section 3.13.10, A27): sealed under the root
//! key inside `SQLCipher` (spec section 3.4 invariant 2), so a profile reopens
//! with the password alone. [`RootKeyHandle::bind_with_seed`] seals the seed and
//! writes it with the account binding in one transaction while the database is
//! staged (a new profile, a recovery, the activation of a linked device; ADR 0025
//! section 2.8.5). Opening never writes the seed: a profile without its binding
//! or sealed seed is refused with `RecordMissing`. The stored seed is opened with
//! the root key and checked against the binding; a caller's seed must name the
//! bound account. The handle never lends the opened seed: `stored_account` opens
//! it into a new account for each use.

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    device::DeviceId,
    local_protection::{RootKey, seed_wrap::SealedSeed},
    registration_id::RegistrationId,
    seed::Seed,
};
use pigeon_store::{
    account_binding::{self, account_of_seed, check_bound_to},
    database::Database,
    error::StoreError,
};

use super::RootKeyHandle;
use crate::{binding::account_error, error::KeyProtectionError};

impl RootKeyHandle {
    /// The account step of every open, before the device state is read; returns
    /// the account id the profile keeps while open. With a caller's seed, the
    /// profile must hold its records, the seed must name the bound account and
    /// the stored seed must open for it; without one, the stored seed is opened
    /// and its account is returned. Nothing is written.
    ///
    /// # Errors
    /// In order: `RecordMissing`, `AccountMismatch` for a caller seed of another
    /// account, `Protection` when the stored seed does not open.
    pub fn check_open_account(
        &self,
        database: &Database,
        caller_seed: Option<&Seed>,
    ) -> Result<AccountId, KeyProtectionError> {
        match caller_seed {
            Some(seed) => {
                check_caller_seed(database, &self.root_key, seed)?;
                Ok(account_of_seed(seed)?)
            }
            None => Ok(account_of_seed(&open_stored(database, &self.root_key)?)?),
        }
    }

    /// Seals `seed` under this key and stores it with the account binding in one
    /// transaction; a profile that holds a sealed seed already keeps it.
    ///
    /// # Errors
    /// `AccountMismatch` for another account (nothing stored), `Protection`,
    /// `Sqlite`.
    pub fn bind_with_seed(&self, database: &Database, seed: &Seed) -> Result<(), StoreError> {
        let account_id = account_of_seed(seed)?;
        let sealed = SealedSeed::seal(seed, &self.root_key)?;
        account_binding::bind_with_sealed_seed(database, &account_id, &sealed)
    }

    /// The account of the device `device_id` over the seed the profile keeps,
    /// opened with this key and checked against its account binding: the seed
    /// moves into a new account, so the handle lends no seed.
    ///
    /// # Errors
    /// `RecordMissing` for a profile with no binding or no sealed seed,
    /// `Protection` when the seed does not open, the store errors of a malformed
    /// record.
    pub fn stored_account(
        &self,
        database: &Database,
        device_id: DeviceId,
        registration_id: RegistrationId,
    ) -> Result<Account, KeyProtectionError> {
        let seed = open_stored(database, &self.root_key)?;
        Ok(Account::for_device(seed, device_id, registration_id))
    }
}

/// The binding and the sealed seed of the profile in `database`. Errors:
/// `RecordMissing` for a profile with no binding or no sealed seed; the store
/// errors of a malformed record.
pub(crate) fn stored_records(
    database: &Database,
) -> Result<([u8; ACCOUNT_ID_LEN], SealedSeed), KeyProtectionError> {
    let bound =
        account_binding::stored_account(database)?.ok_or(KeyProtectionError::RecordMissing)?;
    let sealed =
        account_binding::sealed_seed(database)?.ok_or(KeyProtectionError::RecordMissing)?;
    Ok((bound, sealed))
}

/// Opens the sealed seed of the profile in `database` for its stored binding.
/// Errors: `RecordMissing` as [`stored_records`]; `Protection` when it does not
/// open.
pub(crate) fn open_stored(
    database: &Database,
    root_key: &RootKey,
) -> Result<Seed, KeyProtectionError> {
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
) -> Result<(), KeyProtectionError> {
    let (bound, sealed) = stored_records(database)?;
    check_bound_to(database, seed).map_err(account_error)?;
    sealed.open(root_key, &bound).map(drop)?;
    Ok(())
}
