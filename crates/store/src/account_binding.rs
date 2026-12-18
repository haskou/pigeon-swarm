// SPDX-License-Identifier: AGPL-3.0-only
//! The account a profile belongs to (spec §3.2).
//!
//! A profile holds one device of one account: its device key is listed in that account's
//! `DeviceList` and its prekeys are signed for it. Opening it with the seed of another account
//! would run them under an identity that never listed them, so the profile remembers its account
//! id and refuses a seed that derives another.
//! One record, `account.id.v1`, holds the 32 public bytes of the [`AccountId`]. The first open
//! binds it with [`Database::put_if_absent`], so two racing handles end with one account.
//! Next to it, `seed.sealed.v1` holds the account's seed sealed under the root key (`SealedSeed`,
//! spec §3.4 invariant 2), so the profile reopens with the password alone.
//! [`bind_with_sealed_seed`] writes both in one `SQLCipher` transaction: a profile never holds a
//! sealed seed without the binding that names its account. The sealed seed is written once and
//! never replaced; its AAD names the bound account and `SealedSeed::open` checks the opened seed
//! against the binding again. Notes: ADR 0001 section 2.7.3, `account_binding.rs`.

use pigeon_core::account::seed_account_keys;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::local_protection::seed_wrap::SealedSeed;
use pigeon_crypto::seed::Seed;

use crate::database::{Database, RawRecords};
use crate::error::{IdentityError, StoreError};

/// The name of the record in the database.
const RECORD_NAME: &str = "account.id.v1";
/// The name of the sealed seed record.
const SEALED_SEED_RECORD_NAME: &str = "seed.sealed.v1";

/// Binds the profile in `database` to `account_id` the first time, and checks
/// it against the stored binding every time after.
///
/// The error carries neither id: the caller knows which seed it passed.
///
/// # Errors
///
/// [`IdentityError::AccountMismatch`] when the profile is bound to another
/// account, [`IdentityError::AccountRecordMalformed`] when the stored record is
/// not 32 bytes (nothing is rewritten over it), [`StoreError::BackendFault`].
pub fn bind_or_check(database: &Database, account_id: &AccountId) -> Result<(), StoreError> {
    bind_or_check_on(database, account_id)
}

/// Binds the profile in `database` to `account_id` as [`bind_or_check`] does,
/// and stores `sealed_seed` when the profile holds none yet, in **one**
/// transaction: both records are stored, or neither is.
///
/// The caller seals the seed of `account_id` (`SealedSeed::seal` derives the
/// id from the seed itself). A profile that already holds a sealed seed keeps
/// it: the record is never replaced, so a second seal cannot swap it.
///
/// # Errors
///
/// [`IdentityError::AccountMismatch`] when the profile is bound to another
/// account (nothing is stored), [`IdentityError::AccountRecordMalformed`],
/// [`StoreError::BackendFault`].
pub fn bind_with_sealed_seed(
    database: &Database,
    account_id: &AccountId,
    sealed_seed: &SealedSeed,
) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        bind_or_check_on(transaction, account_id)?;
        transaction.put_if_absent(SEALED_SEED_RECORD_NAME, &sealed_seed.to_bytes())?;
        Ok(())
    })
}

/// The 32 bytes of the stored account binding, or `None` for a profile that
/// was never bound.
///
/// # Errors
///
/// [`IdentityError::AccountRecordMalformed`] when the record is not 32 bytes,
/// [`StoreError::BackendFault`].
pub fn stored_account(database: &Database) -> Result<Option<[u8; ACCOUNT_ID_LEN]>, StoreError> {
    stored_account_on(database)
}

/// [`stored_account`] through `records`: the database itself, or the handle of an open
/// transaction, so a decision made inside a commit reads the binding the commit sees.
///
/// # Errors
///
/// As [`stored_account`].
pub(crate) fn stored_account_on(
    records: &impl RawRecords,
) -> Result<Option<[u8; ACCOUNT_ID_LEN]>, StoreError> {
    let Some(stored) = records.get(RECORD_NAME)? else {
        return Ok(None);
    };
    <[u8; ACCOUNT_ID_LEN]>::try_from(stored.as_slice())
        .map(Some)
        .map_err(|_| StoreError::Identity(IdentityError::AccountRecordMalformed))
}

/// Checks that `account_id` is the stored binding of the profile in `database`,
/// without writing one: every reader of the profile's own records checks the
/// caller's account this way.
///
/// # Errors
///
/// [`IdentityError::AccountMismatch`] for another account;
/// [`IdentityError::AccountRecordMalformed`] for a profile without a binding.
pub fn check_bound(database: &Database, account_id: &AccountId) -> Result<(), StoreError> {
    let bound = stored_account(database)?
        .ok_or(StoreError::Identity(IdentityError::AccountRecordMalformed))?;
    if &bound == account_id.as_bytes() {
        Ok(())
    } else {
        Err(StoreError::Identity(IdentityError::AccountMismatch))
    }
}

/// Checks that `seed` names the account the profile in `database` is bound to.
///
/// # Errors
///
/// As [`check_bound`].
pub fn check_bound_to(database: &Database, seed: &Seed) -> Result<(), StoreError> {
    check_bound(database, &account_of_seed(seed)?)
}

/// The account id of `seed` (ADR 0001 section 2.9): the one of both its keys,
/// from `seed_account_keys`. A failed derivation is `CryptoError::Internal`,
/// the error a seed key derivation has; the signer never refuses one seed's pair.
///
/// # Errors
///
/// [`CryptoError::Internal`] as [`StoreError::Crypto`] for a failed derivation.
pub fn account_of_seed(seed: &Seed) -> Result<AccountId, StoreError> {
    let keys = seed_account_keys(seed).map_err(|_| CryptoError::Internal)?;
    Ok(*keys.account_id())
}

/// The sealed seed the profile holds, or `None` when it holds none.
///
/// # Errors
///
/// [`StoreError::Protection`] with the version or length error of
/// `SealedSeed::from_bytes` for a record that is not one sealed seed;
/// [`StoreError::BackendFault`].
pub fn sealed_seed(database: &Database) -> Result<Option<SealedSeed>, StoreError> {
    database
        .get(SEALED_SEED_RECORD_NAME)?
        .map(|record| SealedSeed::from_bytes(&record).map_err(StoreError::from))
        .transpose()
}

/// [`bind_or_check`] through `records`: the database itself, or the handle of
/// an open transaction.
fn bind_or_check_on(records: &impl RawRecords, account_id: &AccountId) -> Result<(), StoreError> {
    records.put_if_absent(RECORD_NAME, account_id.as_bytes())?;
    let stored = records
        .get(RECORD_NAME)?
        .ok_or(StoreError::Identity(IdentityError::AccountRecordMalformed))?;
    let stored = <&[u8; ACCOUNT_ID_LEN]>::try_from(stored.as_slice())
        .map_err(|_| StoreError::Identity(IdentityError::AccountRecordMalformed))?;
    if stored == account_id.as_bytes() {
        Ok(())
    } else {
        Err(StoreError::Identity(IdentityError::AccountMismatch))
    }
}
