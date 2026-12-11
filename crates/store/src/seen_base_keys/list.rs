// SPDX-License-Identifier: AGPL-3.0-only
//! The per-account list of seen base keys (ADR 0014 section 2.6.2): every seen-base-key row a
//! first-message commit stores is listed under its sender account, for a message request, an
//! accepted correspondent and the own account alike. Row `seen-base-key.list.v1.<account, 64
//! hex>`: format `0x01`, the count `k` in `1..=254`, then `k` entries of signed prekey id
//! (u32), Kyber prekey id (u32) and base key (33 bytes, type byte `0x05`), strictly ascending,
//! exactly `2 + 41 k` bytes; any other form is [`SessionError::BaseKeyListMalformed`], never read
//! as "no list". A missing list is an empty one (ADR 0028 section 2.5.9).
//!
//! [`read_list_in`] reads the facts of the room rule of `pigeon_core::base_key_list` in the
//! transaction of the commit; [`insert_listed_in`] applies the room that rule decided, as a
//! compare-and-swap on the list bytes and the owner state, and is the one public writer of a
//! seen-base-key row.

use pigeon_core::base_key_list::{
    ACCOUNT_BASE_KEY_CAP, AccountBaseKeyCap, BaseKeyListRead, BaseKeyOwner, BaseKeyRoom,
    PrekeyPairIds,
};
use pigeon_core::message_requests::AccountBytes;
use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_crypto::hex;
use pigeon_crypto::session::seen_base_key::BASE_KEY_BYTES;

pub use self::keys::{BaseKeyEntry, KeyList};
use super::{contains_in, insert_in};
use crate::database::{RawRecords, Transaction};
use crate::error::{SessionError, StoreError};
use crate::{account_binding, correspondents};

mod keys;

/// The prefix of a list name; the account as 64 lower-case hex digits follows.
const LIST_PREFIX: &str = "seen-base-key.list.v1.";

/// The format byte of a list, the only one this version writes and reads.
const FORMAT: u8 = 0x01;

/// The length of one entry: both prekey ids and the base key.
pub const ENTRY_LEN: usize = 4 + 4 + BASE_KEY_BYTES;

/// The type byte of a serialized Curve25519 key (ADR 0001 section 2.9).
const CURVE_KEY_TYPE: u8 = 0x05;

/// Whether the base key of `entry` is in the one canonical form a list holds: the type byte of a
/// serialized Curve25519 key. The writer and the reader both refuse any other.
const fn has_curve_type(entry: &BaseKeyEntry) -> bool {
    entry.base_key()[0] == CURVE_KEY_TYPE
}

const fn malformed() -> StoreError {
    StoreError::Session(SessionError::BaseKeyListMalformed)
}

/// The name of the list of `account`: computed, never parsed.
pub(crate) fn list_name(account: &AccountBytes) -> String {
    format!("{LIST_PREFIX}{}", hex::encode(account))
}

/// Reads a stored list back.
///
/// # Errors
///
/// [`SessionError::BaseKeyListMalformed`] for any form the writer does not write.
pub(crate) fn decode_list(record: &[u8]) -> Result<KeyList, StoreError> {
    let mut reader = RecordReader::open(record, FORMAT).map_err(|_| malformed())?;
    let count = usize::from(reader.u8().map_err(|_| malformed())?);
    if !(1..=ACCOUNT_BASE_KEY_CAP).contains(&count) || reader.rest().len() != count * ENTRY_LEN {
        return Err(malformed());
    }
    let mut entries: Vec<BaseKeyEntry> = Vec::with_capacity(count);
    for _ in 0..count {
        let entry = BaseKeyEntry::read_back(
            reader.u32().map_err(|_| malformed())?,
            reader.u32().map_err(|_| malformed())?,
            reader.array().map_err(|_| malformed())?,
        );
        // The ids are big endian, so the order of the fields is the order of the bytes.
        let ascending = entries.last().is_none_or(|last| *last < entry);
        if !has_curve_type(&entry) || !ascending {
            return Err(malformed());
        }
        entries.push(entry);
    }
    reader.finish().map_err(|_| malformed())?;
    Ok(KeyList::from_ascending(entries))
}

/// The stored form of `list`.
///
/// # Errors
///
/// [`SessionError::BaseKeyListMalformed`] for an empty list, one over the count byte or an entry
/// whose base key lacks the type byte `0x05`: such a list is never written, so the writer stores
/// nothing the reader refuses.
pub(crate) fn encode_list(list: &KeyList) -> Result<Vec<u8>, StoreError> {
    if list.is_empty()
        || list.len() > ACCOUNT_BASE_KEY_CAP
        || !list.entries().iter().all(has_curve_type)
    {
        return Err(malformed());
    }
    let mut out = RecordWriter::new(FORMAT);
    out.put_u8(u8::try_from(list.len()).map_err(|_| malformed())?);
    for entry in list.entries() {
        out.put_u32(entry.signed_prekey_id());
        out.put_u32(entry.kyber_prekey_id());
        out.put(entry.base_key());
    }
    Ok(out.finish())
}

/// The owner state of `account` as the transaction sees it: the own account bound to the profile,
/// else an account with a correspondent record, else a request. A record that does not read back
/// is an error, never taken for another state.
fn owner_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<BaseKeyOwner, StoreError> {
    if account_binding::stored_account_on(transaction)?.as_ref() == Some(account) {
        Ok(BaseKeyOwner::Own(*account))
    } else if correspondents::contains_bytes_in(transaction, account)? {
        Ok(BaseKeyOwner::Accepted(*account))
    } else {
        Ok(BaseKeyOwner::Request(*account))
    }
}

/// The list of `account` as stored, `None` for an account with none.
fn stored_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(transaction
        .get(&list_name(account))?
        .map(|stored| stored.to_vec()))
}

/// The list of `account` decoded, empty for an account with none (ADR 0028 section 2.5.9).
///
/// # Errors
///
/// [`SessionError::BaseKeyListMalformed`] for a list that is not canonical;
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub(crate) fn list_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<KeyList, StoreError> {
    stored_in(transaction, account)?
        .map(|stored| decode_list(&stored))
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Removes the list of `account` by name without reading it: a damaged list goes too. The
/// seen-base-key rows it names are not touched here.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub(crate) fn delete_list_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &list_name(account))?;
    Ok(())
}

/// The facts of the room rule for the list of `account`, read inside `transaction`: the owner
/// state (the own account bound to the profile, else a correspondent record, else a request),
/// the exact list bytes and the live entries. Only when the stored count is at the cap of the
/// owner under `cap` is each distinct prekey pair of the list probed, one name per pair; the
/// pairs with no row left are returned for the write to drop.
///
/// # Errors
///
/// [`SessionError::BaseKeyListMalformed`] for a list that is not canonical; the errors of a
/// correspondent record or a row that does not read back; [`StoreError::BackendFault`].
pub fn read_list_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    cap: AccountBaseKeyCap,
) -> Result<BaseKeyListRead, StoreError> {
    let owner = owner_in(transaction, account)?;
    let stored = stored_in(transaction, account)?;
    let list = stored
        .as_deref()
        .map(decode_list)
        .transpose()?
        .unwrap_or_default();
    if list.len() < cap.limit(&owner) {
        return Ok(BaseKeyListRead::new(owner, stored, list.len(), Vec::new()));
    }
    let (live, dead_pairs) = probe_pairs(transaction, &list)?;
    Ok(BaseKeyListRead::new(owner, stored, live, dead_pairs))
}

/// How many entries of `list` are live and which prekey pairs hold none: the entries of a pair are
/// contiguous, and the row of the first of them stands for the pair, because the rows of a pair
/// leave together with its wipe, or with their own list.
fn probe_pairs(
    transaction: &Transaction<'_>,
    list: &KeyList,
) -> Result<(usize, Vec<PrekeyPairIds>), StoreError> {
    let mut live = 0;
    let mut dead_pairs = Vec::new();
    for group in list.entries().chunk_by(|a, b| a.pair() == b.pair()) {
        if contains_in(transaction, &group[0])? {
            live += group.len();
        } else {
            dead_pairs.push(group[0].pair());
        }
    }
    Ok((live, dead_pairs))
}

/// Checks the live count and the dead pairs of `read` against `current`, the list the room was
/// decided from: every dead pair is listed and its first entry has no row left, and the live
/// count is the length of the list less the entries of the dead pairs. A room made from other
/// facts would pass the cap or drop live entries whose rows stay, so it is refused as a changed
/// list. One read per dead pair; none when there is none.
fn check_facts(
    transaction: &Transaction<'_>,
    current: &KeyList,
    read: &BaseKeyListRead,
) -> Result<(), StoreError> {
    let changed = || StoreError::Session(SessionError::BaseKeyListChanged);
    for pair in read.dead_pairs() {
        let first = current
            .entries()
            .iter()
            .find(|entry| entry.pair() == *pair)
            .ok_or_else(changed)?;
        if contains_in(transaction, first)? {
            return Err(changed());
        }
    }
    let dead = current
        .entries()
        .iter()
        .filter(|entry| read.dead_pairs().contains(&entry.pair()))
        .count();
    if read.live() + dead != current.len() {
        return Err(changed());
    }
    Ok(())
}

/// Lists `key` under the account of `room` and stores its seen-base-key row, inside
/// `transaction`: the entries of the dead pairs of the room are dropped and the key is added in
/// its place, written only while the list still holds the bytes and the account the owner state
/// the room was decided from. The list is written before its row, so a row already stored is
/// refused after the list was swapped: the caller rolls the transaction back.
///
/// # Errors
///
/// [`SessionError::BaseKeyListChanged`] when the list no longer holds the bytes of the room;
/// [`SessionError::BaseKeyOwnerChanged`] when the owner state changed; nothing is written in
/// either; also when the live count or a dead pair of the room does not match the list and the rows
/// (`BaseKeyListChanged`). [`SessionError::SeenBaseKeyStored`] when the row of `key` is stored already (the
/// caller rolls the transaction back); [`StoreError::BackendFault`].
pub fn insert_listed_in(
    transaction: &Transaction<'_>,
    room: BaseKeyRoom,
    key: &BaseKeyEntry,
) -> Result<(), StoreError> {
    let read = room.into_read();
    let account = *read.owner().account();
    if owner_in(transaction, &account)? != *read.owner() {
        return Err(StoreError::Session(SessionError::BaseKeyOwnerChanged));
    }
    let current = read
        .stored()
        .map(decode_list)
        .transpose()?
        .unwrap_or_default();
    check_facts(transaction, &current, &read)?;
    let list = current.without_pairs(read.dead_pairs()).with(*key);
    let bytes = encode_list(&list)?;
    let name = list_name(&account);
    // One read of the list row decides and writes: the list is replaced only while it still holds
    // the bytes the room was decided from, and made only while it is still absent.
    let swapped = match read.stored() {
        Some(expected) => RawRecords::replace_if(transaction, &name, expected, &bytes)?,
        None => RawRecords::put_if_absent(transaction, &name, &bytes)?,
    };
    if !swapped {
        return Err(StoreError::Session(SessionError::BaseKeyListChanged));
    }
    if !insert_in(transaction, key)? {
        return Err(StoreError::Session(SessionError::SeenBaseKeyStored));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
