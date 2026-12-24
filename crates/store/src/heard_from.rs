// SPDX-License-Identifier: AGPL-3.0-only
//! The mark that a text of a contact was stored in the chat on this device since the contact was
//! added (ADR 0011 section 2.6.7).
//!
//! Record `heard-from.v1.<account id>`, exactly the byte `1`; no record means that no text was
//! stored. It is written with the first received row of the account, in the transaction of that
//! row, by the one write path of the history. It stays when the history is deleted or pruned, and
//! `contact_removal` removes it with every other family of the account. Any other value is
//! [`ContactError::HeardFromMalformed`], never read as "no text", but it stops no receive: the
//! writer does not read it. It is shown to the user and never read by an authorization rule. It
//! says who wrote to the user, so it is not logged.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;

use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

/// The prefix of a mark, closed to the generic writers of the database; the account id in
/// lower-case hex follows.
pub(crate) const RESERVED_PREFIX: &str = "heard-from.v1.";

/// The whole value of a mark.
const MARK: [u8; 1] = [1];

/// The name of the mark of `account_id`: one name per account.
fn record_name(account_id: &AccountId) -> String {
    format!("{RESERVED_PREFIX}{}", hex::encode(account_id.as_bytes()))
}

/// Marks that a text of `account_id` is stored in the chat, inside `transaction`. A mark that is
/// there stays, also a damaged one, which is not read here.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub(crate) fn mark_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    RawRecords::put_if_absent(transaction, &record_name(account_id), &MARK).map(drop)
}

/// Removes the mark of `account_id`, inside `transaction`. An account with none changes nothing; a
/// mark that is not canonical goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub(crate) fn delete_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &record_name(account_id))?;
    Ok(())
}

/// Whether a text of `account_id` was stored in the chat on this device since the contact was
/// added.
///
/// # Errors
///
/// [`ContactError::HeardFromMalformed`] for a stored value that is not the one this module writes;
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn contains(database: &Database, account_id: &AccountId) -> Result<bool, StoreError> {
    match database.get(&record_name(account_id))? {
        None => Ok(false),
        Some(stored) if stored.as_slice() == MARK => Ok(true),
        Some(_) => Err(StoreError::Contact(ContactError::HeardFromMalformed)),
    }
}

/// Stores `value` as the mark of `account_id` with no check, for a test of a
/// damaged one: the generic writers refuse the name. It exists under the `test-support` feature,
/// which only a dev-dependency turns on.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
#[cfg(any(test, feature = "test-support"))]
#[inline(never)]
pub fn plant_row_for_a_test(
    database: &Database,
    account_id: &AccountId,
    value: &[u8],
) -> Result<(), StoreError> {
    RawRecords::put(database, &record_name(account_id), value)
}
