// SPDX-License-Identifier: AGPL-3.0-only
//! The fan-out records of a device (spec section 3.8.10, "The new device after the reply"; section
//! 4.5.5; ADR 0021 section 2.5.3): which devices of an account it already sent the grant-only
//! message of its mailbox to, kept per account so a restart repeats nothing.
//!
//! Record `linking.fanout.v1.<account id>`, format 1: the account bytes, a done count and the
//! done entries (device key hash, network id), strictly ascending, at most [`MAX_DONE_ENTRIES`]
//! (127 device ids times 64 networks, derived from the limits of an `IdentityDoc` and a
//! `DeviceList`). The name is computed from the bytes and compared, never parsed back. The record
//! holds no secret and is never logged.
//! Three events create a record: the activation of a linked device ([`add_pending_in`]), a change
//! of the grant ([`rearm_in`]) and an answer that a device of a contact did not get
//! ([`rearm_device_in`]), the only one that a message of a peer reaches. The fan-out marks a device
//! done ([`mark_done_in`]) or deletes the record ([`finish`]).
//! A value that is not exactly the encoding under its own name is
//! [`ContactError::FanoutRecordMalformed`]: refused whole by every other call, and [`list`] counts
//! it as pending. At an arming a value that is no record is replaced by an empty one: the account
//! is to be told, so it holds nothing to protect.
//! Layout: ADR 0021 section 2.5.3, `grant_fanout.rs`.

use std::cmp::Ordering;

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::hex;
use pigeon_proto::identity_records::{MAX_DEVICE_ID, MAX_NETWORKS, NetworkId};

use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

/// The prefix of a fan-out record name; the account id in lower-case hex
/// follows.
const NAME_PREFIX: &str = "linking.fanout.v1.";

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// Length of the device key hash of a done entry.
const KEY_HASH_LEN: usize = 32;

/// The most done entries one record holds: every device id of the account
/// (1 to [`MAX_DEVICE_ID`]) in every network its `IdentityDoc` lists (at most
/// [`MAX_NETWORKS`], spec section 3.10.3). Derived, not chosen.
pub const MAX_DONE_ENTRIES: usize = MAX_DEVICE_ID as usize * MAX_NETWORKS;

/// One correspondent device and one network the grant-only message went to: the
/// hash of the device key (`SHA-256("pigeon.device-address.v1" || key)`) and the
/// network of the own mailbox the grant was for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoneEntry {
    key_hash: [u8; KEY_HASH_LEN],
    network: NetworkId,
}

impl DoneEntry {
    /// The entry of the device whose key hashes to `key_hash` and the mailbox
    /// in `network`.
    #[must_use]
    pub const fn new(key_hash: [u8; KEY_HASH_LEN], network: NetworkId) -> Self {
        Self { key_hash, network }
    }

    /// The hash of the device key.
    #[must_use]
    pub const fn key_hash(&self) -> &[u8; KEY_HASH_LEN] {
        &self.key_hash
    }

    /// The network of the own mailbox the grant was for.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// Appends the canonical bytes of the entry to `out`: the key hash, the
    /// length byte and the network id.
    fn write(&self, out: &mut RecordWriter) {
        let network = self.network.as_bytes();
        out.put(&self.key_hash);
        // A `NetworkId` is at most 255 bytes, so the length always fits.
        out.put_u8(u8::try_from(network.len()).unwrap_or(u8::MAX));
        out.put(network);
    }

    /// One done entry read from `reader`: a key hash, a length byte of at least
    /// 1 and the network id of that length.
    fn read(reader: &mut RecordReader<'_>) -> Result<Self, StoreError> {
        let key_hash = reader.array::<KEY_HASH_LEN>().map_err(layout)?;
        let network = reader.prefixed_u8().map_err(layout)?;
        let network = NetworkId::new(network.to_vec()).map_err(|_| malformed())?;
        Ok(Self { key_hash, network })
    }
}

/// Entries order by their encoded bytes, the order the record keeps them in:
/// the key hash has a fixed width, so the length byte decides next and then
/// the network id.
impl Ord for DoneEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        let (mine, theirs) = (self.network.as_bytes(), other.network.as_bytes());
        (self.key_hash, mine.len(), mine).cmp(&(other.key_hash, theirs.len(), theirs))
    }
}

impl PartialOrd for DoneEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The fan-out record of one account: its id and the entries
/// already done. No secret; a record is read, changed and deleted only against
/// the exact bytes that were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanoutRecord {
    account: [u8; ACCOUNT_ID_LEN],
    done: Vec<DoneEntry>,
}

impl FanoutRecord {
    /// The record of `account` with nothing done.
    const fn pending(account: [u8; ACCOUNT_ID_LEN]) -> Self {
        Self {
            account,
            done: Vec::new(),
        }
    }

    /// The account this record is for.
    #[must_use]
    pub const fn account(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account
    }

    /// Whether the grant-only message for the device that hashes to `key_hash`
    /// and the mailbox in `network` is already recorded as sent.
    #[must_use]
    pub fn is_done(&self, key_hash: &[u8; KEY_HASH_LEN], network: &NetworkId) -> bool {
        self.done
            .iter()
            .any(|entry| entry.key_hash == *key_hash && entry.network == *network)
    }

    /// The canonical bytes of the record.
    ///
    /// # Errors
    ///
    /// [`ContactError::FanoutRecordMalformed`] when the entries are more than
    /// [`MAX_DONE_ENTRIES`]: a record that no reader would accept is not
    /// written.
    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let count = u16::try_from(self.done.len())
            .ok()
            .filter(|count| usize::from(*count) <= MAX_DONE_ENTRIES)
            .ok_or(malformed())?;
        let mut out = RecordWriter::new(FORMAT);
        out.put(&self.account);
        out.put_u16(count);
        for entry in &self.done {
            entry.write(&mut out);
        }
        Ok(out.finish())
    }

    /// The record stored under `name` with the value `bytes`, read strictly:
    /// the format, the exact length, the strictly ascending entries, the bound
    /// of the done count and the account bytes that equal the name.
    fn decode(name: &str, bytes: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(bytes, FORMAT).map_err(layout)?;
        let account = reader.array::<ACCOUNT_ID_LEN>().map_err(layout)?;
        if name != record_name(&account) {
            return Err(malformed());
        }
        let count = usize::from(reader.u16().map_err(layout)?);
        if count > MAX_DONE_ENTRIES {
            return Err(malformed());
        }
        let mut done: Vec<DoneEntry> = Vec::with_capacity(count);
        for _ in 0..count {
            let entry = DoneEntry::read(&mut reader)?;
            if done.last().is_some_and(|previous| *previous >= entry) {
                return Err(malformed());
            }
            done.push(entry);
        }
        reader.finish().map_err(layout)?;
        Ok(Self { account, done })
    }

    /// This record with no device done in `network`.
    fn without(mut self, network: &NetworkId) -> Self {
        self.done.retain(|entry| entry.network != *network);
        self
    }

    /// This record with the device of `entry` not done in its network.
    fn without_entry(mut self, entry: &DoneEntry) -> Self {
        self.done.retain(|held| held != entry);
        self
    }

    /// This record with `entry` done, and only the entries `keep` accepts left
    /// (the new one included): the caller prunes what its fetched list no longer
    /// names, so the record stays within its bound.
    fn with_done(&self, entry: DoneEntry, keep: impl Fn(&DoneEntry) -> bool) -> Self {
        let mut done: Vec<DoneEntry> = self
            .done
            .iter()
            .filter(|held| **held != entry && keep(held))
            .cloned()
            .collect();
        if keep(&entry) {
            done.push(entry);
        }
        done.sort_unstable();
        Self {
            account: self.account,
            done,
        }
    }
}

/// The fan-out records of the profile, in ascending order of account bytes, and
/// how many stored values were refused as malformed (they are pending and are
/// neither read nor changed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// The records that read canonically, ascending by account.
    pub records: Vec<FanoutRecord>,
    /// The stored values that did not read canonically.
    pub malformed: usize,
}

/// Writes the empty fan-out record of `account`, one of the carried
/// correspondents, inside the transaction of the activation. A record that is
/// already stored for the account is left as it is, so a second call changes
/// nothing; a stored value that is not a record of this account is refused and
/// not overwritten.
///
/// Its one caller is the activation of a linked device: no message of a peer
/// calls it.
///
/// # Errors
///
/// [`ContactError::FanoutRecordMalformed`] for a stored value under the name
/// that does not read canonically; [`StoreError::BackendFault`].
pub fn add_pending_in(
    transaction: &Transaction<'_>,
    account: &[u8; ACCOUNT_ID_LEN],
) -> Result<(), StoreError> {
    let name = record_name(account);
    let created = FanoutRecord::pending(*account).encode()?;
    if transaction.put_if_absent(&name, &created)? {
        return Ok(());
    }
    let stored = transaction.get(&name)?.ok_or(malformed())?;
    FanoutRecord::decode(&name, &stored).map(drop)
}

/// Makes every device of `account` one the grant of the mailbox in `network` is still to be sent
/// to, inside the transaction that changes that grant: writes the empty record, or drops the done
/// entries of `network` from the stored one. A stored value that is not a record of this account
/// is replaced by the empty record, so it neither stops a rotation of the mailbox nor hides who is
/// to be told.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn rearm_in(
    transaction: &Transaction<'_>,
    account: &[u8; ACCOUNT_ID_LEN],
    network: &NetworkId,
) -> Result<(), StoreError> {
    let name = record_name(account);
    let stored = transaction.get(&name)?;
    let armed = stored
        .and_then(|stored| FanoutRecord::decode(&name, &stored).ok())
        .map_or_else(
            || FanoutRecord::pending(*account),
            |record| record.without(network),
        );
    RawRecords::put(transaction, &name, &armed.encode()?)
}

/// Makes the device and network of `entry` ones the grant is still to be sent to, inside
/// `transaction`; every other device of `account` stays as it is. With no record stored nobody of
/// the account was left to tell, so the new record holds `others`, the entries of its other active
/// devices and networks, as done. A stored value that is not a record of this account says nothing
/// of who was told, so it is replaced by the empty record, as in [`rearm_in`].
///
/// # Errors
///
/// [`ContactError::FanoutRecordMalformed`] for more than [`MAX_DONE_ENTRIES`] of `others` (nothing
/// is written); [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn rearm_device_in(
    transaction: &Transaction<'_>,
    account: &[u8; ACCOUNT_ID_LEN],
    entry: &DoneEntry,
    mut others: Vec<DoneEntry>,
) -> Result<(), StoreError> {
    let name = record_name(account);
    let record = if let Some(stored) = transaction.get(&name)? {
        FanoutRecord::decode(&name, &stored).unwrap_or_else(|_| FanoutRecord::pending(*account))
    } else {
        others.sort_unstable();
        others.dedup();
        FanoutRecord {
            account: *account,
            done: others,
        }
    };
    RawRecords::put(transaction, &name, &record.without_entry(entry).encode()?)
}

/// The fan-out records of the profile, ascending by account bytes. A value that
/// does not read canonically is counted in [`Pending::malformed`] and nothing
/// else is done with it.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn list(database: &Database) -> Result<Pending, StoreError> {
    let mut pending = Pending {
        records: Vec::new(),
        malformed: 0,
    };
    // The names are the hex of the account bytes, so name order is byte order.
    for name in database.names_with_prefix(NAME_PREFIX)? {
        let Some(stored) = database.get(&name)? else {
            continue;
        };
        match FanoutRecord::decode(&name, &stored) {
            Ok(record) => pending.records.push(record),
            Err(StoreError::Contact(ContactError::FanoutRecordMalformed)) => pending.malformed += 1,
            Err(other) => return Err(other),
        }
    }
    Ok(pending)
}

/// Whether a value is stored as the fan-out record of `account`, one that does not read
/// canonically too: that account is still to be told.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn is_stored_in(
    transaction: &Transaction<'_>,
    account: &[u8; ACCOUNT_ID_LEN],
) -> Result<bool, StoreError> {
    Ok(transaction.get(&record_name(account))?.is_some())
}

/// The fan-out record of `account` as it is stored now; `None` for a contact deleted since
/// [`list`] read it.
///
/// # Errors
///
/// [`ContactError::FanoutRecordMalformed`] for a value that does not read canonically;
/// [`StoreError::BackendFault`].
pub fn load(
    database: &Database,
    account: &[u8; ACCOUNT_ID_LEN],
) -> Result<Option<FanoutRecord>, StoreError> {
    let name = record_name(account);
    let Some(stored) = database.get(&name)? else {
        return Ok(None);
    };
    FanoutRecord::decode(&name, &stored).map(Some)
}

/// Records `entry` as done for `record`, keeping only the entries `keep`
/// accepts, and returns the record as it is once `transaction` commits: a compare-and-swap
/// against the bytes `record` was read as.
///
/// # Errors
///
/// [`ContactError::FanoutChanged`] when another writer moved the record since it
/// was read, or it is no longer stored (nothing is written; read it again);
/// [`ContactError::FanoutRecordMalformed`] when the new record would exceed its
/// bound; [`StoreError::BackendFault`].
pub fn mark_done_in(
    transaction: &Transaction<'_>,
    record: &FanoutRecord,
    entry: DoneEntry,
    keep: impl Fn(&DoneEntry) -> bool,
) -> Result<FanoutRecord, StoreError> {
    let marked = record.with_done(entry, keep);
    let replaced = transaction.replace_if(
        &record_name(&record.account),
        &record.encode()?,
        &marked.encode()?,
    )?;
    if replaced { Ok(marked) } else { Err(changed()) }
}

/// Deletes `record` once nothing is left to send for its correspondent: only
/// while the stored value is still exactly the bytes `record` was read as, so a
/// damaged value is never deleted.
///
/// # Errors
///
/// [`ContactError::FanoutChanged`] when the stored value is not those bytes
/// (nothing is deleted); [`StoreError::BackendFault`].
pub fn finish(database: &Database, record: &FanoutRecord) -> Result<(), StoreError> {
    let name = record_name(&record.account);
    let expected = record.encode()?;
    database.transaction(|transaction| {
        let stored = transaction.get(&name)?;
        if stored.as_deref().map(Vec::as_slice) != Some(expected.as_slice()) {
            return Err(changed());
        }
        transaction.delete(&name)?;
        Ok(())
    })
}

/// Removes the fan-out record of `account_id`, inside `transaction`: a deleted contact is sent no
/// grant by a device that is still linking. A record that is not canonical goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    transaction.delete(&record_name(account_id.as_bytes()))?;
    Ok(())
}

/// The name of the record of the account whose id is `account`: one name per
/// account, the lower-case hex of exactly its 32 bytes. Public so that a test
/// of a caller that plants or reads a record by name uses this layout and does
/// not copy it.
#[must_use]
pub fn record_name(account: &[u8; ACCOUNT_ID_LEN]) -> String {
    format!("{NAME_PREFIX}{}", hex::encode(account))
}

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::FanoutRecordMalformed)
}

const fn changed() -> StoreError {
    StoreError::Contact(ContactError::FanoutChanged)
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}

#[cfg(test)]
mod tests;
