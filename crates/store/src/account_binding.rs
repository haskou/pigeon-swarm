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

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};

use crate::database::Database;
use crate::error::StoreError;

/// The name of the record in the database.
const RECORD_NAME: &str = "account.id.v1";

/// Binds the profile in `database` to `account_id` the first time, and checks
/// it against the stored binding every time after.
///
/// The error carries neither id: the caller knows which seed it passed.
///
/// # Errors
///
/// [`StoreError::AccountMismatch`] when the profile is bound to another
/// account, [`StoreError::AccountRecordMalformed`] when the stored record is
/// not 32 bytes (nothing is rewritten over it), [`StoreError::Sqlite`].
pub fn bind_or_check(database: &Database, account_id: &AccountId) -> Result<(), StoreError> {
    database.put_if_absent(RECORD_NAME, account_id.as_bytes())?;
    let stored = database
        .get(RECORD_NAME)?
        .ok_or(StoreError::AccountRecordMalformed)?;
    let stored = <&[u8; ACCOUNT_ID_LEN]>::try_from(stored.as_slice())
        .map_err(|_| StoreError::AccountRecordMalformed)?;
    if stored == account_id.as_bytes() {
        Ok(())
    } else {
        Err(StoreError::AccountMismatch)
    }
}
