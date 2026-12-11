// SPDX-License-Identifier: AGPL-3.0-only
//! The base keys of the first messages this device accepted (ADR 0011 section 2.6, "Replay and
//! delivery order"): a first message whose base key is here is a replay, and every open refuses it.
//!
//! libsignal refuses a replay only while the session record of the sender holds the state the
//! message started, and a record can be lost; this set makes that check durable. `pigeon-crypto`
//! asks it through its `SeenBaseKeys` port ([`SeenBaseKeyTable`], read only); the receiver stores
//! the key with [`insert_listed_in`] in the transaction that stores the session, the contact and
//! the prekey record, so the key is stored with the session or not at all. Row
//! `seen-base-key.v1.<signed prekey id>.<Kyber prekey id>.<base key, 66 hex>`, value one format
//! byte. The name comes from a [`SeenBaseKey`] built after the canonical check of the 33-byte key
//! (ADR 0001 section 2.9), so one key has one name. Any other value is refused whole
//! ([`SessionError::SeenBaseKeyMalformed`]), never read as "not seen".
//!
//! Every row a first-message commit stores is listed under its sender account in one list per
//! account (`list.rs`, row `seen-base-key.list.v1.<account, 64 hex>`), for a message request, an
//! accepted correspondent and the own account alike. The list has owner states: a request (no
//! correspondent record), an accepted correspondent and the own account. Accepting a request
//! keeps its list; the delete of a contact removes the list without reading it and keeps the
//! rows; the eviction of a request removes the list and the rows it names. The only other way a
//! row goes is the wipe of its retired prekey pair (`delete_pair_in`, called by
//! [`crate::private_prekeys::drop_retired`]). The prefix `seen-base-key.` is closed to the
//! generic writers and deleters. Growth and reasons: ADR 0014 section 2.6.2.

use pigeon_crypto::error::CryptoError;
use pigeon_crypto::hex;
use pigeon_crypto::prekeys::StaticPrekeyIds;
use pigeon_crypto::session::seen_base_key::{SeenBaseKey, SeenBaseKeys};

#[cfg(test)]
pub(crate) use self::list::list_name;
pub use self::list::{BaseKeyEntry, ENTRY_LEN, KeyList, insert_listed_in, read_list_in};
pub(crate) use self::list::{delete_list_in, list_in};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{SessionError, StoreError};

mod list;

/// The namespace of the seen base keys, closed to the generic writers and deleters: a row deleted
/// from outside reopens the replay of its first message, and a list written from outside passes
/// the room rule. Only this module writes and removes these names, through `RawRecords`. The
/// comparison is byte-exact.
pub(crate) const RESERVED_PREFIX: &str = "seen-base-key.";

/// The prefix of a seen-base-key record name; the prekey pair and the base key
/// follow.
const NAME_PREFIX: &str = "seen-base-key.v1.";

/// The format byte of a seen base key, the only one this version writes and
/// reads.
const FORMAT_SEEN: u8 = 1;

/// The whole value of a seen base key's record.
const SEEN_RECORD: [u8; 1] = [FORMAT_SEEN];

/// The seen base keys of a [`Database`], read only: the `SeenBaseKeys` port
/// that every open of a first message asks. Any failure to read, also a stored
/// record that is not the one this module writes, is an error and never "not
/// seen", so the open fails instead of letting a replay through.
pub struct SeenBaseKeyTable<'database> {
    database: &'database Database,
}

impl<'database> SeenBaseKeyTable<'database> {
    /// The seen base keys of `database`.
    #[must_use]
    pub const fn new(database: &'database Database) -> Self {
        Self { database }
    }
}

impl SeenBaseKeys for SeenBaseKeyTable<'_> {
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        contains(self.database, base_key).map_err(|_| CryptoError::SessionStoreFailed)
    }
}

/// Whether `base_key` was stored, with the same prekey pair.
///
/// # Errors
///
/// [`SessionError::SeenBaseKeyMalformed`] for a stored record that is not the one
/// this module writes: a damaged record is never read as "not seen";
/// [`StoreError::BackendFault`].
pub fn contains(database: &Database, base_key: &SeenBaseKey) -> Result<bool, StoreError> {
    contains_named(database, &record_name(base_key))
}

/// Stores the row `entry` names inside `transaction`, with the other writes of the transaction
/// or not at all. Returns `true` when this call stored it and `false` when it was already stored
/// (by an earlier commit, or by another handle or process since the caller opened the message): the
/// caller then refuses the message and rolls the whole transaction back. A stored record is never
/// written over. Crate-private: a row is stored only with its list, by [`insert_listed_in`].
///
/// # Errors
///
/// [`SessionError::SeenBaseKeyMalformed`] when the stored record is not the one
/// this module writes; [`StoreError::BackendFault`].
pub(crate) fn insert_in(
    transaction: &Transaction<'_>,
    entry: &BaseKeyEntry,
) -> Result<bool, StoreError> {
    insert_named(transaction, &record_name_of_entry(entry))
}

/// Deletes every seen base key of the prekey pair `pair` inside `transaction`
/// and returns how many there were: one range on the record names, which start
/// with the pair. Crate-private: only the wipe of the retired pair calls it,
/// in the transaction that stores the set without that pair.
///
/// # Errors
///
/// [`StoreError::BackendFault`], [`StoreError::ContainerAuthentication`],
/// [`StoreError::RecordAuthentication`] (nothing is deleted).
pub(crate) fn delete_pair_in(
    transaction: &Transaction<'_>,
    pair: StaticPrekeyIds,
) -> Result<usize, StoreError> {
    delete_pair_named(transaction, pair.signed_prekey_id(), pair.kyber_prekey_id())
}

/// Whether the row of `entry` is stored, read in the transaction that decides on it.
///
/// # Errors
///
/// As [`contains`].
pub(crate) fn contains_in(
    transaction: &Transaction<'_>,
    entry: &BaseKeyEntry,
) -> Result<bool, StoreError> {
    contains_named(transaction, &record_name_of_entry(entry))
}

/// Deletes the rows `entries` name, one point delete each, and returns how many were there: a
/// row already gone with its prekey pair is nothing to delete. Crate-private: only the eviction
/// of a message request, which holds the list of the rows its commits stored, calls it.
///
/// # Errors
///
/// [`StoreError::BackendFault`], [`StoreError::ContainerAuthentication`],
/// [`StoreError::RecordAuthentication`].
pub(crate) fn delete_listed_in(
    transaction: &Transaction<'_>,
    entries: &[BaseKeyEntry],
) -> Result<usize, StoreError> {
    let mut deleted = 0;
    for entry in entries {
        if RawRecords::delete(transaction, &record_name_of_entry(entry))? {
            deleted += 1;
        }
    }
    Ok(deleted)
}

/// Deletes the rows of the pair (`signed_prekey_id`, `kyber_prekey_id`).
fn delete_pair_named(
    transaction: &Transaction<'_>,
    signed_prekey_id: u32,
    kyber_prekey_id: u32,
) -> Result<usize, StoreError> {
    let (first, end) = pair_name_range(signed_prekey_id, kyber_prekey_id);
    transaction.delete_name_range(&first, &end)
}

/// The names of the pair's rows lie at or above the first name and below the
/// end: `/` is the byte after the `.` that follows the two ids.
fn pair_name_range(signed_prekey_id: u32, kyber_prekey_id: u32) -> (String, String) {
    let pair = pair_prefix(signed_prekey_id, kyber_prekey_id);
    (format!("{pair}."), format!("{pair}/"))
}

/// The start of every name of a pair: the prefix, then both ids as eight
/// lower-case hex digits.
fn pair_prefix(signed_prekey_id: u32, kyber_prekey_id: u32) -> String {
    format!("{NAME_PREFIX}{signed_prekey_id:08x}.{kyber_prekey_id:08x}")
}

/// Whether the record `name` is stored; a stored one must be the record of a
/// seen base key.
fn contains_named(reader: &impl RawRecords, name: &str) -> Result<bool, StoreError> {
    match reader.get(name)? {
        Some(stored) => check_record(&stored).map(|()| true),
        None => Ok(false),
    }
}

/// Writes the record `name` unless one is stored, in one statement, and says
/// whether this call wrote it.
fn insert_named(writer: &impl RawRecords, name: &str) -> Result<bool, StoreError> {
    if writer.put_if_absent(name, &SEEN_RECORD)? {
        return Ok(true);
    }
    let stored = writer
        .get(name)?
        .ok_or(StoreError::Session(SessionError::SeenBaseKeyMalformed))?;
    check_record(&stored).map(|()| false)
}

/// Accepts exactly the value this module writes: one byte, format 1.
fn check_record(stored: &[u8]) -> Result<(), StoreError> {
    if stored == SEEN_RECORD {
        Ok(())
    } else {
        Err(StoreError::Session(SessionError::SeenBaseKeyMalformed))
    }
}

/// The name of the record of `base_key`.
fn record_name(base_key: &SeenBaseKey) -> String {
    record_name_of(
        base_key.signed_prekey_id(),
        base_key.kyber_prekey_id(),
        base_key.base_key(),
    )
}

/// The name of the row a list entry names.
fn record_name_of_entry(entry: &BaseKeyEntry) -> String {
    record_name_of(
        entry.signed_prekey_id(),
        entry.kyber_prekey_id(),
        entry.base_key(),
    )
}

/// The one name of a base key accepted with a prekey pair: both ids as eight
/// lower-case hex digits, then the hex of exactly the canonical key bytes.
fn record_name_of(signed_prekey_id: u32, kyber_prekey_id: u32, base_key: &[u8]) -> String {
    format!(
        "{}.{}",
        pair_prefix(signed_prekey_id, kyber_prekey_id),
        hex::encode(base_key)
    )
}

#[cfg(test)]
mod tests;
