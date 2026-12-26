// SPDX-License-Identifier: AGPL-3.0-only
//! The unsent text: a text the person sent that no send took yet (ADR 0021 section 2.6.2,
//! "Unsent"). It is no copy: it has no message id, no device and no delivery state, nothing ends
//! it by age, and no pass over the copies reads or removes it.
//!
//! Format 1, exact, no trailing byte: the format byte, the id its history row will have (16), the
//! sequence (`u64` big-endian: its place among the unsent texts of its account, assigned only by
//! [`store_unsent_in`]), the time of the press (`u64` big-endian, milliseconds since 1970), a
//! one-byte length (1 to 255) and the network id, a `u32` big-endian length and the text (the text
//! rule of `pigeon_proto::payload_envelope`).
//!
//! A search by id, a count and a delete go by name and read no text. A row that is not canonical
//! is never deleted by a read and never fails the read of the others: it is counted, holds its
//! place in the room and goes with its conversation or contact. The end of the use of a network on
//! this device deletes the unsent texts of that network ([`delete_unsent_of_network_in`]).

use std::collections::BTreeSet;

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::record::RecordReader;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::hex;
use pigeon_crypto::random::history_row_id::HISTORY_ROW_ID_LEN;
use pigeon_proto::identity_records::{MAX_NETWORK_ID_BYTES, NetworkId};
use pigeon_proto::payload_envelope::{MAX_TEXT_BYTES, text_body_length};
use zeroize::Zeroizing;

use super::names::{NameRange, UNSENT_PREFIX, unsent_identity, unsent_name};
use super::queue::{account_of_part, counted_bytes, counted_names, unsent_bytes};
use super::room::{check_bytes, check_unsent_bytes, check_unsent_counts};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{OutboxError, StoreError};
use crate::history;

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// The bytes of a value besides its network id and its text.
const FIXED_BYTES: usize = 1 + HISTORY_ROW_ID_LEN + 8 + 8 + 1 + 4;

/// The longest stored value: a value above it is refused before any field is read.
const MAX_UNSENT_VALUE_BYTES: usize = FIXED_BYTES + MAX_NETWORK_ID_BYTES + MAX_TEXT_BYTES;

/// A text to store as unsent. No `Debug`: it holds message content.
pub struct NewUnsentText<'a> {
    /// The id the history row of the message will have.
    pub id: RowId,
    /// The time of the press, in milliseconds since 1970.
    pub time_ms: u64,
    /// The id bytes of the network the text goes in, 1 to 255.
    pub network: &'a [u8],
    /// The text, 1 to `MAX_TEXT_BYTES` bytes of strict UTF-8.
    pub text: &'a [u8],
}

/// One stored unsent text, wiped on drop. No `Debug`, `Display`, `Clone` or `Serialize`: it holds
/// message content.
pub struct UnsentText {
    id: RowId,
    time_ms: u64,
    network: Vec<u8>,
    text: Zeroizing<Vec<u8>>,
}

impl UnsentText {
    /// The id the history row of the message will have.
    #[must_use]
    pub const fn id(&self) -> RowId {
        self.id
    }

    /// The time of the press, in milliseconds since 1970.
    #[must_use]
    pub const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The id bytes of the network the text goes in.
    #[must_use]
    pub fn network(&self) -> &[u8] {
        &self.network
    }

    /// The text, in the buffer it was read into.
    #[must_use]
    pub fn into_text(self) -> Zeroizing<Vec<u8>> {
        self.text
    }
}

/// The unsent texts of one account.
pub struct UnsentOfAccount {
    /// The texts that read back, in the order they were stored.
    pub texts: Vec<UnsentText>,
    /// How many rows of the account do not read back. They are still stored.
    pub unreadable: usize,
}

/// The accounts that have an unsent text.
pub struct UnsentAccounts {
    /// The accounts whose contact reads back, ascending by account bytes.
    pub accounts: Vec<AccountId>,
    /// How many accounts have rows and no contact that reads back.
    pub unreadable: usize,
}

/// Stores `new` as an unsent text of `account` at the next sequence of the account, in the
/// caller's transaction, under the room of the outbox and the half of each cap that unsent texts
/// may take. With `replaces` the unsent text of that id goes in the same step and holds no room
/// against the new one. An id of `replaces` that names no unsent text and no sent message is of a
/// text that was deleted: the new text is stored all the same.
///
/// Whether the account may have an unsent text at all is asked by the caller, in this
/// transaction.
///
/// # Errors
/// [`OutboxError::UnsentOfAnotherAccount`] when `replaces` names an unsent text of another account
/// and [`OutboxError::UnsentAlreadySent`] when it names a sent message;
/// [`OutboxError::CopyInvalid`] for a network id or a text the layout refuses;
/// [`OutboxError::OutboxFull`]; [`OutboxError::SequenceExhausted`];
/// [`HistoryError::HistoryMalformed`](crate::error::HistoryError::HistoryMalformed) for a sent row
/// of that id that does not read; [`StoreError::BackendFault`] and the authentication errors of
/// the store. The caller returns the error from its closure, which rolls every write back.
pub fn store_unsent_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    new: &NewUnsentText<'_>,
    replaces: Option<&RowId>,
) -> Result<(), StoreError> {
    let mut unsent = unsent_names(transaction)?;
    let of_account = NameRange::unsent_account(account).first;
    let sequence = next_sequence(&unsent, &of_account)?;
    if let Some(old) = replaces {
        match position_of(&unsent, old) {
            Some(at) if unsent[at].starts_with(&of_account) => {
                RawRecords::delete(transaction, &unsent.remove(at))?;
            }
            Some(_) => return Err(OutboxError::UnsentOfAnotherAccount.into()),
            None if history::holds_sent_row(transaction, old)? => {
                return Err(OutboxError::UnsentAlreadySent.into());
            }
            None => {}
        }
    }
    let value = encode(new, sequence)?;
    let copies = counted_names(transaction)?;
    check_unsent_counts(&copies, &unsent, account, settings)?;
    check_unsent_bytes(unsent_bytes(transaction)?, value.len(), settings)?;
    check_bytes(counted_bytes(transaction)?, value.len(), settings)?;
    RawRecords::put(
        transaction,
        &unsent_name(account, sequence, &new.id),
        &value,
    )
}

/// Deletes the unsent text `id`, whatever its account, in the caller's transaction.
///
/// # Errors
/// [`OutboxError::UnsentNotThere`] when no unsent text has the id; [`StoreError::BackendFault`] and
/// the authentication errors of the store.
pub fn delete_unsent_in(transaction: &Transaction<'_>, id: &RowId) -> Result<(), StoreError> {
    let names = unsent_names(transaction)?;
    let at = position_of(&names, id).ok_or(OutboxError::UnsentNotThere)?;
    RawRecords::delete(transaction, &names[at]).map(drop)
}

/// Deletes every unsent text of `network`, of every account, in the caller's transaction, with no
/// record: an unsent text is no copy and has no delivery state. A row that is not canonical has no
/// network and stays. It reads the unsent texts once, which their caps bound. How many it deleted.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub(crate) fn delete_unsent_of_network_in(
    transaction: &Transaction<'_>,
    network: &NetworkId,
) -> Result<usize, StoreError> {
    let range = NameRange::all_unsent();
    let mut deleted = 0;
    for (name, value) in RawRecords::read_name_range(transaction, &range.first, &range.end)? {
        let sent_in = canonical_unsent(&name, &value);
        if sent_in.is_some_and(|text| text.network() == network.as_bytes()) {
            RawRecords::delete(transaction, &name)?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

/// Ends the unsent text `id` of `account` in the caller's transaction, the one that writes the
/// history row of its message: the room it held is free for what the transaction counts next.
///
/// # Errors
/// [`OutboxError::UnsentNotThere`] when the account has no unsent text of the id: it was deleted or
/// replaced since the send read it. The caller returns the error from its closure, which rolls
/// every write back; [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn end_unsent_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    id: &RowId,
) -> Result<(), StoreError> {
    let names = transaction.names_with_prefix(&NameRange::unsent_account(account).first)?;
    let at = position_of(&names, id).ok_or(OutboxError::UnsentNotThere)?;
    RawRecords::delete(transaction, &names[at]).map(drop)
}

/// The unsent text `id` of the account whose bytes are `claim`, for the send of it. One value is
/// read, and nothing is written.
///
/// # Errors
/// [`OutboxError::UnsentNotThere`] when no unsent text has the id;
/// [`OutboxError::UnsentOfAnotherAccount`]; [`OutboxError::RecordMalformed`] for a row that does
/// not read back, which stays; [`StoreError::BackendFault`] and the authentication errors of the
/// store.
pub fn unsent_of_claim(
    database: &Database,
    claim: &[u8; ACCOUNT_ID_LEN],
    id: &RowId,
) -> Result<UnsentText, StoreError> {
    let names = unsent_names(database)?;
    let name = &names[position_of(&names, id).ok_or(OutboxError::UnsentNotThere)?];
    // The name is canonical, so its account part is exactly the digits of one account.
    if !name.starts_with(&format!("{UNSENT_PREFIX}{}.", hex::encode(claim))) {
        return Err(OutboxError::UnsentOfAnotherAccount.into());
    }
    let value = RawRecords::get(database, name)?.ok_or(OutboxError::UnsentNotThere)?;
    canonical_unsent(name, &value).ok_or_else(|| OutboxError::RecordMalformed.into())
}

/// The unsent texts of `account`. Nothing is written.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn unsent_of_account(
    database: &Database,
    account: &AccountId,
) -> Result<UnsentOfAccount, StoreError> {
    let range = NameRange::unsent_account(account);
    let mut read = UnsentOfAccount {
        texts: Vec::new(),
        unreadable: 0,
    };
    // The range is read in name order, which for the names of one account is sequence order.
    for (name, value) in RawRecords::read_name_range(database, &range.first, &range.end)? {
        match canonical_unsent(&name, &value) {
            Some(text) => read.texts.push(text),
            None => read.unreadable += 1,
        }
    }
    Ok(read)
}

/// The accounts that have an unsent text, from the names alone and one contact row for each: an
/// account is never parsed back from the digits of a name. Nothing is written.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn accounts_with_unsent(database: &Database) -> Result<UnsentAccounts, StoreError> {
    let names = unsent_names(database)?;
    let parts: BTreeSet<&str> = names
        .iter()
        .filter_map(|name| name.strip_prefix(UNSENT_PREFIX)?.split('.').next())
        .collect();
    let mut found = UnsentAccounts {
        accounts: Vec::with_capacity(parts.len()),
        unreadable: 0,
    };
    for part in parts {
        match account_of_part(database, part)? {
            Some(account) => found.accounts.push(account),
            None => found.unreadable += 1,
        }
    }
    Ok(found)
}

/// Every name of the unsent range: each holds a place in the room, canonical or not.
pub(super) fn unsent_names(reader: &impl RawRecords) -> Result<Vec<String>, StoreError> {
    reader.names_with_prefix(UNSENT_PREFIX)
}

/// As [`unsent_names`], without the unsent text `sent`: the one a send is about to end, whose
/// place its first copy takes.
pub(super) fn unsent_names_but(
    reader: &impl RawRecords,
    sent: Option<&RowId>,
) -> Result<Vec<String>, StoreError> {
    let mut names = unsent_names(reader)?;
    if let Some(at) = sent.and_then(|id| position_of(&names, id)) {
        names.remove(at);
    }
    Ok(names)
}

/// Where the canonical name with the id `id` is in `names`.
fn position_of(names: &[String], id: &RowId) -> Option<usize> {
    names
        .iter()
        .position(|name| unsent_identity(name).is_some_and(|identity| identity.id == *id))
}

/// One above the largest sequence of the canonical names of `names` that start with
/// `of_account`, or 0 for none. It never wraps: a wrapped text would go before the older ones.
fn next_sequence(names: &[String], of_account: &str) -> Result<u64, StoreError> {
    let largest = names
        .iter()
        .filter(|name| name.starts_with(of_account))
        .filter_map(|name| unsent_identity(name))
        .map(|identity| identity.sequence)
        .max();
    largest.map_or(Ok(0), |largest| {
        largest
            .checked_add(1)
            .ok_or_else(|| OutboxError::SequenceExhausted.into())
    })
}

/// The stored value of `new` at `sequence`, built in one zeroizing buffer of its exact size, so no
/// regrowth leaves a copy of the text behind.
///
/// # Errors
/// [`OutboxError::CopyInvalid`] for an empty or oversized network id and for a text that is not
/// one valid text.
fn encode(new: &NewUnsentText<'_>, sequence: u64) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let invalid = || StoreError::from(OutboxError::CopyInvalid);
    text_body_length(new.text).map_err(|_| invalid())?;
    let text_length = u32::try_from(new.text.len()).map_err(|_| invalid())?;
    let network_length = u8::try_from(new.network.len()).map_err(|_| invalid())?;
    if network_length == 0 {
        return Err(invalid());
    }
    let size = FIXED_BYTES + new.network.len() + new.text.len();
    let mut value = Zeroizing::new(Vec::with_capacity(size));
    value.push(FORMAT);
    value.extend_from_slice(new.id.as_bytes());
    value.extend_from_slice(&sequence.to_be_bytes());
    value.extend_from_slice(&new.time_ms.to_be_bytes());
    value.push(network_length);
    value.extend_from_slice(new.network);
    value.extend_from_slice(&text_length.to_be_bytes());
    value.extend_from_slice(new.text);
    Ok(value)
}

/// The unsent text a row holds, when the row is canonical: the name is exactly an unsent name and
/// the value is a text that says the id and the sequence of its name.
fn canonical_unsent(name: &str, value: &[u8]) -> Option<UnsentText> {
    let identity = unsent_identity(name)?;
    let (text, sequence) = decode(value)?;
    (text.id == identity.id && sequence == identity.sequence).then_some(text)
}

/// The text a stored value holds and its sequence, or `None` for a value the writer would not
/// write. Every field has a fixed place and an exact length, so a value has one encoding.
fn decode(value: &[u8]) -> Option<(UnsentText, u64)> {
    if value.len() > MAX_UNSENT_VALUE_BYTES {
        return None;
    }
    let mut reader = RecordReader::open(value, FORMAT).ok()?;
    let id = RowId::from_bytes(reader.array::<HISTORY_ROW_ID_LEN>().ok()?);
    let sequence = reader.u64().ok()?;
    let time_ms = reader.u64().ok()?;
    let network = reader.prefixed_u8().ok()?.to_vec();
    let text = Zeroizing::new(reader.prefixed_u32().ok()?.to_vec());
    reader.finish().ok()?;
    if network.is_empty() || text_body_length(&text).is_err() {
        return None;
    }
    let text = UnsentText {
        id,
        time_ms,
        network,
        text,
    };
    Some((text, sequence))
}

#[cfg(test)]
mod tests;
