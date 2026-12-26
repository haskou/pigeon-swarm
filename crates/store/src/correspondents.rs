// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of this account (ADR 0021 section 2.5, "Rules for sending and
//! accepting a grant"): the accounts this device started a conversation with, replied to, or
//! added as a contact. A write grant and the answer to an intro fallback go only to an active
//! device of an account in this set, so a stranger whose first message was never answered learns
//! no write key.
//!
//! Only a user action adds an account; no receive path writes here, so a message that merely
//! arrived never makes its sender a correspondent. Only the deletion of its contact removes an
//! account ([`delete_in`]); blocking is not this record, ADR 0021 section 2.7. An account that
//! becomes a correspondent stops being a message request: adding it removes its request head in
//! the same transaction and keeps its list of seen base keys (ADR 0014 section 2.6.2). Record
//! `correspondent.v1.<account id>`, the format byte `2` and one byte that says how the account was
//! accepted ([`AcceptedBy`]); anything else is refused whole
//! ([`ContactError::CorrespondentMalformed`]), never read as "not a correspondent", so damage
//! fails closed. How the account was accepted is what the user did first: a later add does not
//! change it. It is shown to the user and never read by an authorization rule, which asks only
//! whether the account is here ([`contains`]). The trust state is a record of its own
//! ([`trust`]). A linked device starts with the carried set (ADR 0025 section 2.8.2), written by
//! [`add_carried_in`] because an [`AccountId`] has no constructor from bytes. The record names an
//! account, so it is not logged; it holds no secret. Notes: ADR 0021 section 2.5.3,
//! `correspondents.rs`.

pub mod trust;

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::hex;

use crate::contacts::ContactRow;
use crate::database::{Database, RawRecords, Transaction, range_of_prefix};
use crate::error::{ContactError, MessageRequestError, StoreError};
use crate::{contacts, message_requests};

/// The prefix of a correspondent record name, closed to the generic writers of the database; the
/// account id in lower-case hex follows.
pub(crate) const NAME_PREFIX: &str = "correspondent.v1.";

/// The format byte of an accepted correspondent, the only one this version
/// writes and reads.
const FORMAT: u8 = 2;

/// The whole value of an accepted correspondent's record: the format byte and the way.
type Record = [u8; 2];

/// What the user did when an account was first accepted on this device. A front end shows it; no
/// rule of sending, granting or trust reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptedBy {
    /// The user added it from a contact card.
    Card,
    /// The user added it from an entry of a username lookup.
    Username,
    /// The user accepted its message request, or answered it.
    Request,
    /// This device does not know: the user wrote to it first, or the linking carried it.
    NotKnown,
}

/// What the user added an account from. The other two ways of [`AcceptedBy`] come from this module
/// alone, so no caller states them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddedFrom {
    /// A contact card.
    Card,
    /// An entry of a username lookup.
    Username,
}

impl AcceptedBy {
    /// The stored form.
    const fn encode(self) -> Record {
        let way = match self {
            Self::Card => 1,
            Self::Username => 2,
            Self::Request => 3,
            Self::NotKnown => 4,
        };
        [FORMAT, way]
    }

    /// Reads the stored form back: exactly the values this module writes.
    fn decode(stored: &[u8]) -> Result<Self, StoreError> {
        match stored {
            [FORMAT, 1] => Ok(Self::Card),
            [FORMAT, 2] => Ok(Self::Username),
            [FORMAT, 3] => Ok(Self::Request),
            [FORMAT, 4] => Ok(Self::NotKnown),
            _ => Err(StoreError::Contact(ContactError::CorrespondentMalformed)),
        }
    }
}

impl From<AddedFrom> for AcceptedBy {
    fn from(from: AddedFrom) -> Self {
        match from {
            AddedFrom::Card => Self::Card,
            AddedFrom::Username => Self::Username,
        }
    }
}

/// As [`add_in`], in a transaction of its own and with no check of the trust record: for tests
/// only, because a user action accepts an account through the rule of the SDK.
///
/// # Errors
///
/// As [`add_in`].
#[cfg(any(test, feature = "test-support"))]
#[inline(never)]
pub fn add_for_a_test(database: &Database, account_id: &AccountId) -> Result<(), StoreError> {
    database.transaction(|transaction| add_in(transaction, account_id))
}

/// Adds `account_id` to the accepted correspondents with the other writes of the
/// [`Transaction`], or not at all. Adding an account that is already in the set changes nothing
/// and succeeds. It reads no trust record: the caller applies the rule of an acceptance in the
/// same transaction (ADR 0021 section 2.5). An account with an open message request, also one whose
/// head does not read back, is accepted [`AcceptedBy::Request`]; any other is
/// [`AcceptedBy::NotKnown`].
///
/// # Errors
///
/// [`ContactError::CorrespondentMalformed`] when the stored record of the account
/// is not the one this module writes (it is not overwritten);
/// [`MessageRequestError::RequestTextsLeft`] while the message request of the account holds a
/// text, which the caller moves or deletes first; [`StoreError::BackendFault`].
pub fn add_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    let account = account_id.as_bytes();
    // Read before the head goes with the add, and by presence: a damaged head is a request too.
    let by = if message_requests::has_head_in(transaction, account)? {
        AcceptedBy::Request
    } else {
        AcceptedBy::NotKnown
    };
    add_with_requests_removed(transaction, account, by)
}

/// As [`add_in`], for an account the user added from a card or from an entry of a username lookup:
/// that is the way kept with it, also when it has an open message request.
///
/// # Errors
///
/// As [`add_in`].
pub fn add_from_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    from: AddedFrom,
) -> Result<(), StoreError> {
    add_with_requests_removed(transaction, account_id.as_bytes(), from.into())
}

/// As [`add_in`], for an account that came as bytes in the set the linking
/// provisioning carried (ADR 0025 section 2.8.2). Its one caller is the
/// activation of a linked device in its transaction; no receive path and no user
/// action calls it, because bytes that no verified key produced are only safe
/// from the own device the provisioning proved (checks N1 to N6, the seed binding
/// it to the account). How the user accepted it on the other device did not come with it, so it is
/// [`AcceptedBy::NotKnown`], whatever this profile holds.
///
/// # Errors
///
/// As [`add_in`].
pub fn add_carried_in(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_LEN],
) -> Result<(), StoreError> {
    add_with_requests_removed(transaction, account_id, AcceptedBy::NotKnown)
}

/// How `account_id` was accepted, or `None` for an account that is no accepted correspondent.
///
/// # Errors
///
/// As [`contains`].
pub fn accepted_by(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<AcceptedBy>, StoreError> {
    accepted_by_named(database, &record_name(account_id))
}

/// Whether `account_id` is an accepted correspondent.
///
/// # Errors
///
/// [`ContactError::CorrespondentMalformed`] for a stored record that is not the
/// one this module writes: a damaged record is never read as "not a
/// correspondent", so the caller refuses instead of guessing;
/// [`StoreError::BackendFault`].
pub fn contains(database: &Database, account_id: &AccountId) -> Result<bool, StoreError> {
    contains_named(database, &record_name(account_id))
}

/// As [`contains`], inside a [`Transaction`]: the account is read in the same transaction as the
/// writes that depend on the answer.
///
/// # Errors
///
/// As [`contains`].
pub fn contains_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<bool, StoreError> {
    contains_bytes_in(transaction, account_id.as_bytes())
}

/// [`contains_in`] for the account id as bytes.
pub(crate) fn contains_bytes_in(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_LEN],
) -> Result<bool, StoreError> {
    contains_named(transaction, &record_name_of(account_id))
}

/// The accepted predicate: whether the record `name` is stored, whatever way it holds, refusing a
/// record that is not one this module writes.
fn contains_named(reader: &impl RawRecords, name: &str) -> Result<bool, StoreError> {
    accepted_by_named(reader, name).map(|accepted| accepted.is_some())
}

/// The one read of the record `name`.
fn accepted_by_named(
    reader: &impl RawRecords,
    name: &str,
) -> Result<Option<AcceptedBy>, StoreError> {
    reader
        .get(name)?
        .map(|stored| AcceptedBy::decode(&stored))
        .transpose()
}

/// The accepted correspondents that this profile holds a contact of, and how many records could
/// not be read. It names the user's contacts, so it has no `Debug`, `Clone`, `Display` or
/// `Serialize`.
pub struct AcceptedAccounts {
    /// The accounts, in the order of their record names.
    pub accounts: Vec<AccountId>,
    /// The correspondents whose correspondent record or contact record is damaged.
    pub skipped: usize,
}

/// The accepted correspondents that hold a stored contact, by their accounts alone: the walk of
/// [`visit_accepted_contacts`].
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn accepted_account_ids(database: &Database) -> Result<AcceptedAccounts, StoreError> {
    accepted_in_rows(database)
}

/// As [`accepted_account_ids`], inside a [`Transaction`]: the accounts are read in the same
/// transaction as the writes that name them, so a contact deleted before it is not among them.
///
/// # Errors
///
/// As [`accepted_account_ids`].
pub fn accepted_account_ids_in(
    transaction: &Transaction<'_>,
) -> Result<AcceptedAccounts, StoreError> {
    accepted_in_rows(transaction)
}

/// The body of [`accepted_account_ids`].
fn accepted_in_rows(rows: &impl RawRecords) -> Result<AcceptedAccounts, StoreError> {
    let mut accounts = Vec::new();
    let skipped = walk(rows, |_, contact| {
        accounts.push(*contact.account_id());
        Ok::<_, StoreError>(())
    })?;
    Ok(AcceptedAccounts { accounts, skipped })
}

/// Gives `visit` each accepted correspondent that holds a stored contact, with how it was accepted
/// and the contact as this one read of its record gives it, ascending by the bytes of the account.
/// Returns how many could not be read. One contact at a time is in memory.
///
/// # Errors
///
/// As [`accepted_account_ids`], and the first error of `visit`, which ends the walk.
pub fn visit_accepted_contacts<E: From<StoreError>>(
    database: &Database,
    visit: impl FnMut(AcceptedBy, ContactRow) -> Result<(), E>,
) -> Result<usize, E> {
    walk(database, visit)
}

/// The one listing of the accepted correspondents that hold a stored contact: one range of the
/// correspondent records, then one contact row for each of them. A contact that no correspondent
/// record names (every stranger whose first message was read) is never read, so the cost is the
/// number of accepted correspondents. A correspondent without a stored contact is not listed; a
/// damaged correspondent record or contact row is skipped and counted, never an error: it must
/// not hold a rotation of the mailbox, the linking of a device or a settle of acknowledgements.
fn walk<E: From<StoreError>>(
    rows: &impl RawRecords,
    mut visit: impl FnMut(AcceptedBy, ContactRow) -> Result<(), E>,
) -> Result<usize, E> {
    let mut skipped = 0;
    let (first, end) = range_of_prefix(NAME_PREFIX);
    for (name, stored) in rows.read_name_range(&first, &end)? {
        let Some(digits) = name.strip_prefix(NAME_PREFIX) else {
            continue;
        };
        let Ok(by) = AcceptedBy::decode(&stored) else {
            skipped += 1;
            continue;
        };
        match contacts::row_of_contact_named(rows, digits) {
            Ok(Some(contact)) => visit(by, contact)?,
            Ok(None) => {}
            Err(StoreError::Contact(ContactError::ContactMalformed)) => skipped += 1,
            Err(other) => return Err(other.into()),
        }
    }
    Ok(skipped)
}

/// Removes `account_id` from the accepted correspondents, inside `transaction`: a deleted contact
/// is no correspondent, so no device linked later is sent a grant for it. A record that is not
/// canonical goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &record_name(account_id))?;
    Ok(())
}

/// Stores `value` as the correspondent record of `account_id` with no check, for a test of a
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

/// Adds the account, accepted `by`, and removes its request head, in `transaction`: an account
/// holds a correspondent record or the head of a request, never both. Its list of seen base keys
/// and the rows stay. A text of the request that is still there refuses it with
/// [`MessageRequestError::RequestTextsLeft`], so no path accepts an account and forgets what it
/// wrote: the acceptance moves the texts first (`message_requests/accept.rs`).
fn add_with_requests_removed(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_LEN],
    by: AcceptedBy,
) -> Result<(), StoreError> {
    if message_requests::has_texts_in(transaction, account_id)? {
        return Err(MessageRequestError::RequestTextsLeft.into());
    }
    add_named(transaction, &record_name_of(account_id), by)?;
    message_requests::remove_head_in(transaction, account_id)
}

/// Writes the record `name`, accepted `by`, unless one is stored: the first way stays. A stored one
/// must be the record of an accepted correspondent.
fn add_named(writer: &impl RawRecords, name: &str, by: AcceptedBy) -> Result<(), StoreError> {
    if writer.put_if_absent(name, &by.encode())? {
        return Ok(());
    }
    let stored = writer
        .get(name)?
        .ok_or(StoreError::Contact(ContactError::CorrespondentMalformed))?;
    AcceptedBy::decode(&stored).map(drop)
}

/// The name of the record of `account_id`. Public so that a test of a caller that
/// plants or reads a record by name uses this layout and does not copy it.
#[must_use]
pub fn record_name(account_id: &AccountId) -> String {
    record_name_of(account_id.as_bytes())
}

/// The name of the record of the account whose id is `bytes`: one name per
/// account, the lower-case hex of exactly its 32 bytes.
fn record_name_of(bytes: &[u8; ACCOUNT_ID_LEN]) -> String {
    format!("{NAME_PREFIX}{}", hex::encode(bytes))
}
