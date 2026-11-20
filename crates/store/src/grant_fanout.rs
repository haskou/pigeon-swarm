// SPDX-License-Identifier: AGPL-3.0-only
//! The fan-out records of a linked device (spec section 3.8.10, "The new device
//! after the reply"; section 4.5.5): which correspondent devices the new device
//! already sent its one grant-only message to, kept per carried correspondent so
//! that a restart resumes the fan-out and repeats nothing.
//!
//! # Record name and layout
//!
//! ```text
//! linking.fanout.v1.<account id, 64 lower-case hex digits>
//!   format (1) = 1                                                     1 byte
//!   account                                                           32 bytes
//!   done count                                  unsigned, big endian   2 bytes
//!   done entry, done count times:
//!     device key hash  SHA-256("pigeon.device-address.v1" || device key) 32 bytes
//!     network id length                                1 to 255        1 byte
//!     network id                                                   1..=255 bytes
//! ```
//!
//! The entries are strictly ascending by their encoded bytes (so none repeats),
//! the done count is at most [`MAX_DONE_ENTRIES`] (127 device ids times 64
//! networks, derived from the limits of an `IdentityDoc` and a `DeviceList`, not
//! chosen), and the account bytes equal the name: the name is computed from the
//! bytes and compared, never parsed back, so one record has one name. The record
//! holds no secret and is never logged.
//!
//! # Who writes
//!
//! Only the activation of a linked device creates a record, once per carried
//! correspondent ([`add_pending_in`], inside the transaction that stores the
//! carried set), so no peer can add one: there are at most as many records as
//! carried correspondents. After that the fan-out only marks a device done
//! ([`mark_done`]) or deletes the record when nothing is left ([`finish`]); each
//! mark keeps only the entries its caller still wants, so the record never grows
//! past the active devices of the correspondent times the own networks.
//!
//! # Canonical read
//!
//! A value that is not exactly the encoding of a record under its own name is
//! [`ContactError::FanoutRecordMalformed`]: it is refused whole, never
//! overwritten and never deleted, and [`list`] counts it as pending, so damage
//! fails closed and stays visible, as for the correspondent record.

use std::cmp::Ordering;

use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_proto::identity_records::{MAX_DEVICE_ID, MAX_NETWORKS, NetworkId};

use crate::database::{Database, Transaction};
use crate::error::{ContactError, StoreError};
use crate::mailbox_names::hex;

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

    /// The canonical bytes of the entry: the key hash, the length byte and the
    /// network id.
    fn encode(&self) -> Vec<u8> {
        let network = self.network.as_bytes();
        let mut bytes = Vec::with_capacity(KEY_HASH_LEN + 1 + network.len());
        bytes.extend_from_slice(&self.key_hash);
        // A `NetworkId` is at most 255 bytes, so the length always fits.
        bytes.push(u8::try_from(network.len()).unwrap_or(u8::MAX));
        bytes.extend_from_slice(network);
        bytes
    }
}

/// Entries order by their encoded bytes, the order the record keeps them in.
impl Ord for DoneEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.encode().cmp(&other.encode())
    }
}

impl PartialOrd for DoneEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The fan-out record of one carried correspondent: its account and the entries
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

    /// The carried correspondent this record is for.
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
        let mut bytes = vec![FORMAT];
        bytes.extend_from_slice(&self.account);
        bytes.extend_from_slice(&count.to_be_bytes());
        for entry in &self.done {
            bytes.extend_from_slice(&entry.encode());
        }
        Ok(bytes)
    }

    /// The record stored under `name` with the value `bytes`, read strictly:
    /// the format, the exact length, the strictly ascending entries, the bound
    /// of the done count and the account bytes that equal the name.
    fn decode(name: &str, bytes: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader(bytes);
        if reader.byte()? != FORMAT {
            return Err(malformed());
        }
        let account = *reader.take::<ACCOUNT_ID_LEN>()?;
        if name != record_name(&account) {
            return Err(malformed());
        }
        let count = usize::from(u16::from_be_bytes(*reader.take::<2>()?));
        if count > MAX_DONE_ENTRIES {
            return Err(malformed());
        }
        let mut done: Vec<DoneEntry> = Vec::with_capacity(count);
        for _ in 0..count {
            let entry = reader.entry()?;
            if done.last().is_some_and(|previous| *previous >= entry) {
                return Err(malformed());
            }
            done.push(entry);
        }
        reader.finish()?;
        Ok(Self { account, done })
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
/// This is the only writer of a new record and it has one caller, the
/// activation of a linked device, so no message of a peer can add one.
///
/// # Errors
///
/// [`ContactError::FanoutRecordMalformed`] for a stored value under the name
/// that does not read canonically; [`StoreError::Sqlite`].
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

/// The fan-out records of the profile, ascending by account bytes. A value that
/// does not read canonically is counted in [`Pending::malformed`] and nothing
/// else is done with it.
///
/// # Errors
///
/// [`StoreError::Sqlite`].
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

/// Records `entry` as done for `record`, keeping only the entries `keep`
/// accepts, and returns the record as it is now stored: a compare-and-swap
/// against the bytes `record` was read as.
///
/// # Errors
///
/// [`ContactError::FanoutChanged`] when another writer moved the record since it
/// was read, or it is no longer stored (nothing is written; read it again);
/// [`ContactError::FanoutRecordMalformed`] when the new record would exceed its
/// bound; [`StoreError::Sqlite`].
pub fn mark_done(
    database: &Database,
    record: &FanoutRecord,
    entry: DoneEntry,
    keep: impl Fn(&DoneEntry) -> bool,
) -> Result<FanoutRecord, StoreError> {
    let marked = record.with_done(entry, keep);
    let replaced = database.replace_if(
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
/// (nothing is deleted); [`StoreError::Sqlite`].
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

/// The name of the record of the account whose id is `account`: one name per
/// account, the lower-case hex of exactly its 32 bytes. Public so that a test
/// of a caller that plants or reads a record by name uses this layout and does
/// not copy it.
#[must_use]
pub fn record_name(account: &[u8; ACCOUNT_ID_LEN]) -> String {
    format!("{NAME_PREFIX}{}", hex(account))
}

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::FanoutRecordMalformed)
}

const fn changed() -> StoreError {
    StoreError::Contact(ContactError::FanoutChanged)
}

/// A cursor over the bytes of a record; every read is bounds-checked.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, StoreError> {
        let (first, rest) = self.0.split_first().ok_or(malformed())?;
        self.0 = rest;
        Ok(*first)
    }

    /// The next `N` bytes.
    fn take<const N: usize>(&mut self) -> Result<&[u8; N], StoreError> {
        let (bytes, rest) = self.0.split_first_chunk::<N>().ok_or(malformed())?;
        self.0 = rest;
        Ok(bytes)
    }

    /// One done entry: a key hash, a length byte of at least 1 and the network
    /// id of that length.
    fn entry(&mut self) -> Result<DoneEntry, StoreError> {
        let key_hash = *self.take::<KEY_HASH_LEN>()?;
        let length = usize::from(self.byte()?);
        let (network, rest) = self.0.split_at_checked(length).ok_or(malformed())?;
        self.0 = rest;
        let network = NetworkId::new(network.to_vec()).map_err(|_| malformed())?;
        Ok(DoneEntry { key_hash, network })
    }

    /// Nothing may follow the last entry.
    fn finish(&self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}

#[cfg(test)]
mod tests;
