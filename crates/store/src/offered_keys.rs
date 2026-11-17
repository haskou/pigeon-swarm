// SPDX-License-Identifier: AGPL-3.0-only
//! The device keys this device offered in a `DeviceList` that it published (or
//! tried to publish) and whose linking is not settled yet (ADR 0025 section
//! 2.8.4, A9 "The record of K"; card PS-710).
//!
//! **Why a record.** A9 keeps the signed `DeviceList` that lists the offered key
//! K before the first request leaves. When the publication then fails in a way
//! that may still have reached a node, every holder of those bytes lists K as
//! active, and only a tombstone removes it: the next list this device signs
//! revokes K. The pending linking does not survive a restart, so the keys the
//! rule must revoke are kept here. The record is a **set**: two failed linkings
//! can happen before the next signature.
//!
//! The record is written in the same transaction that keeps the list
//! ([`crate::own_records::replace_in`]), before the first request, and removed
//! in the transaction that stores the grants of the reply
//! ([`crate::received_grants::store_in`]) or once a kept list revokes the key.
//! The module only stores and checks the set; those rules live in the caller.
//!
//! One record, `own.offered_keys.v1`, all integers big endian:
//!
//! ```text
//! format (1)  = 1
//! count (2)   0..=MAX_OFFERED_KEYS
//! count * key (33)   strictly ascending byte order, each a canonical device key
//! ```
//!
//! The value is canonical: [`load`] refuses anything [`OfferedKeys`]' encoder
//! would not have written (format byte, count over the cap, a key that is not a
//! canonical device authentication key, keys out of order or repeated, missing
//! or trailing bytes), so one set has one encoding. A key is public data.
//!
//! **Replacing is a compare-and-swap**, as for the own records: [`replace`]
//! writes only if the stored value is still exactly `expected`.

use std::collections::BTreeMap;

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{OwnRecordError, StoreError};

/// The name of the record in the database.
const RECORD_NAME: &str = "own.offered_keys.v1";
/// The only format byte this module writes and reads.
const FORMAT: u8 = 1;
/// Width of the stored count.
const COUNT_LEN: usize = 2;
/// Width of a serialized device authentication public key: the type byte
/// `0x05` and the 32-byte coordinate (`DeviceAuthPublicKey::serialize`; a unit
/// test pins it).
const KEY_LEN: usize = 33;

/// The most keys the set holds. Every offered key is listed in the `DeviceList`
/// this device kept with it, and a list names at most `MAX_DEVICE_ENTRIES`
/// keys (ADR 0014 section 2.4), so a set that is larger is not one this device
/// wrote.
pub const MAX_OFFERED_KEYS: usize = MAX_DEVICE_ENTRIES;

/// The set of offered device keys. Public data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct OfferedKeys {
    keys: BTreeMap<[u8; KEY_LEN], DeviceAuthPublicKey>,
}

impl OfferedKeys {
    /// The empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the set holds no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// How many keys the set holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether `key` is in the set.
    #[must_use]
    pub fn contains(&self, key: &DeviceAuthPublicKey) -> bool {
        self.keys.contains_key(&key.serialize())
    }

    /// The keys, in ascending byte order.
    pub fn keys(&self) -> impl Iterator<Item = &DeviceAuthPublicKey> {
        self.keys.values()
    }

    /// The set with `key` added. Adding a key that is in the set changes
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`OwnRecordError::OfferedKeysFull`] when the set would hold more than
    /// [`MAX_OFFERED_KEYS`]; nothing is dropped to make room, since a dropped
    /// key is a tombstone that is never signed.
    pub fn with(&self, key: DeviceAuthPublicKey) -> Result<Self, StoreError> {
        let mut next = self.clone();
        next.keys.insert(key.serialize(), key);
        if next.keys.len() > MAX_OFFERED_KEYS {
            return Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysFull));
        }
        Ok(next)
    }

    /// The set without `key`.
    #[must_use]
    pub fn without(&self, key: &DeviceAuthPublicKey) -> Self {
        let mut next = self.clone();
        next.keys.remove(&key.serialize());
        next
    }

    /// The set without the keys for which `settled` is true.
    #[must_use]
    pub fn without_settled(&self, settled: impl Fn(&DeviceAuthPublicKey) -> bool) -> Self {
        Self {
            keys: self
                .keys
                .iter()
                .filter(|(_, key)| !settled(key))
                .map(|(bytes, key)| (*bytes, *key))
                .collect(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + COUNT_LEN + self.keys.len() * KEY_LEN);
        out.push(FORMAT);
        // The count is at most `MAX_OFFERED_KEYS` (checked by `with`), which
        // fits a `u16`.
        let count = u16::try_from(self.keys.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for bytes in self.keys.keys() {
            out.extend_from_slice(bytes);
        }
        out
    }

    fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let malformed = || StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed);
        let (header, mut rest) = record
            .split_at_checked(1 + COUNT_LEN)
            .ok_or_else(malformed)?;
        let [format, high, low] =
            <[u8; 1 + COUNT_LEN]>::try_from(header).map_err(|_| malformed())?;
        if format != FORMAT {
            return Err(malformed());
        }
        let count = usize::from(u16::from_be_bytes([high, low]));
        // The count is checked against the cap and against the bytes that are
        // there before anything is read with it.
        if count > MAX_OFFERED_KEYS || rest.len() != count * KEY_LEN {
            return Err(malformed());
        }
        let mut keys = BTreeMap::new();
        let mut previous: Option<[u8; KEY_LEN]> = None;
        while let Some((bytes, after)) = rest.split_first_chunk::<KEY_LEN>() {
            if previous.is_some_and(|last| last >= *bytes) {
                return Err(malformed());
            }
            let key = DeviceAuthPublicKey::from_serialized(bytes).map_err(|_| malformed())?;
            keys.insert(*bytes, key);
            previous = Some(*bytes);
            rest = after;
        }
        Ok(Self { keys })
    }
}

/// The stored set, or `None` when the record was never written.
///
/// # Errors
///
/// [`OwnRecordError::OfferedKeysMalformed`] for a record that is not exactly what
/// this module writes (nothing is rewritten over it), [`StoreError::Sqlite`].
pub fn load(database: &Database) -> Result<Option<OfferedKeys>, StoreError> {
    database
        .get(RECORD_NAME)?
        .map(|record| OfferedKeys::decode(&record))
        .transpose()
}

/// Writes `new` as the set, if the stored one is still `expected` (`None`:
/// still none), in one statement.
///
/// # Errors
///
/// [`OwnRecordError::OfferedKeysChanged`] when the stored value is no longer
/// `expected` (read again and decide again; nothing was written);
/// [`StoreError::Sqlite`].
pub fn replace(
    database: &Database,
    expected: Option<&OfferedKeys>,
    new: &OfferedKeys,
) -> Result<(), StoreError> {
    replace_with(database, expected, new)
}

/// As [`replace`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all. A lost compare-and-swap is the same
/// [`OwnRecordError::OfferedKeysChanged`], which the caller returns from its closure
/// to roll the transaction back.
///
/// # Errors
///
/// As [`replace`].
pub fn replace_in(
    transaction: &Transaction<'_>,
    expected: Option<&OfferedKeys>,
    new: &OfferedKeys,
) -> Result<(), StoreError> {
    replace_with(transaction, expected, new)
}

fn replace_with(
    writer: &impl RecordWriter,
    expected: Option<&OfferedKeys>,
    new: &OfferedKeys,
) -> Result<(), StoreError> {
    let written = match expected {
        None => writer.put_if_absent(RECORD_NAME, &new.encode())?,
        Some(expected) => writer.replace_if(RECORD_NAME, &expected.encode(), &new.encode())?,
    };
    if written {
        Ok(())
    } else {
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged))
    }
}

#[cfg(test)]
mod tests;
