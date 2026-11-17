// SPDX-License-Identifier: AGPL-3.0-only
//! The account a profile belongs to (spec §3.2, PS-411).
//!
//! A profile holds one device of one account: its device authentication key is
//! listed in that account's `DeviceList`, and its published prekeys are signed
//! for it. Opening the profile with the seed of another account would run the
//! device key and the prekeys under an identity that never listed them, so the
//! profile remembers its account id and refuses a seed that derives another.
//!
//! One record, `account.id.v1`, holds the 32 bytes of the public
//! [`AccountId`]; it is not a secret, and it sits inside the `SQLCipher` page
//! encryption like every record. The first open of a profile binds it
//! ([`Database::put_if_absent`], so two handles that race still end with one
//! account: the first insert wins and the other compares against it). A
//! profile that predates the record (PS-392) is bound by its first open under
//! this build.
//!
//! Next to it, one record `seed.sealed.v1` holds the account's seed sealed
//! under the root key (`SealedSeed`, PS-826; spec §3.4 invariant 2), so the
//! profile reopens with the password alone. [`bind_with_sealed_seed`] writes
//! both records in **one** `SQLCipher` transaction: a profile never holds a
//! sealed seed without the binding that names its account. The sealed seed is
//! written once and never replaced; its AAD names the bound account, and
//! `SealedSeed::open` checks the opened seed against the binding again.

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::local_protection::seed_wrap::SealedSeed;

use crate::database::{Database, RecordWriter};
use crate::error::{IdentityError, StoreError};

/// The name of the record in the database.
const RECORD_NAME: &str = "account.id.v1";
/// The name of the sealed seed record (PS-826).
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
/// not 32 bytes (nothing is rewritten over it), [`StoreError::Sqlite`].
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
/// [`StoreError::Sqlite`].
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
/// [`StoreError::Sqlite`].
pub fn stored_account(database: &Database) -> Result<Option<[u8; ACCOUNT_ID_LEN]>, StoreError> {
    let Some(stored) = database.get(RECORD_NAME)? else {
        return Ok(None);
    };
    <[u8; ACCOUNT_ID_LEN]>::try_from(stored.as_slice())
        .map(Some)
        .map_err(|_| StoreError::Identity(IdentityError::AccountRecordMalformed))
}

/// The sealed seed the profile holds, or `None` for a profile made before
/// PS-826 that no seed-holding open has migrated yet.
///
/// # Errors
///
/// [`StoreError::Protection`] with the version or length error of
/// `SealedSeed::from_bytes` for a record that is not one sealed seed;
/// [`StoreError::Sqlite`].
pub fn sealed_seed(database: &Database) -> Result<Option<SealedSeed>, StoreError> {
    database
        .get(SEALED_SEED_RECORD_NAME)?
        .map(|record| SealedSeed::from_bytes(&record).map_err(StoreError::from))
        .transpose()
}

/// [`bind_or_check`] through `records`: the database itself, or the handle of
/// an open transaction.
fn bind_or_check_on(records: &impl RecordWriter, account_id: &AccountId) -> Result<(), StoreError> {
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
