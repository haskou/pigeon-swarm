// SPDX-License-Identifier: AGPL-3.0-only
//! The pending mark of the mailbox write-key rotation that an own-device
//! revocation starts (ADR 0027 section 2.8; ADR 0021 section 2.6, "When the
//! rotation runs"; card PS-804 writes it, card PS-808 runs the rotation).
//!
//! The mark is the set of **newly revoked keys of other devices** that this
//! device has not rotated for. It holds no deadline and no delay: the random
//! delay of ADR 0021 Q12 and the per-mailbox deadline belong to the rotation
//! card, which also persists the keys it rotated for. This module only joins
//! keys into the set, and only from an [`ObservedTransition`], whose
//! [`ObservedTransition::newly_revoked`] is the one source of those keys
//! (ADR 0027 section 2.8, point 1): the two writers of the observed set, the
//! observation of a received list and the keep of a gated operation, start
//! the rotation in the transaction that commits their transition, so a crash
//! cannot leave a revocation recorded without its mark, or the other way
//! round.
//!
//! Rules (ADR 0027 section 2.8, points 2 and 4):
//!
//! - **One join per commit, idempotent.** [`join_in`] adds exactly the keys the
//!   transition newly revoked and writes nothing when that adds nothing, so a
//!   replayed list, the received copy of a list this device kept, and a commit
//!   that revokes nothing new start nothing.
//! - **The own key is never in the mark.** A device whose own key is revoked is
//!   not a remaining device and rotates nothing.
//!
//! One record, `own.rotation_mark.v1`, all integers big endian:
//!
//! ```text
//! format (1)  = 1
//! count (2)   1..=MAX_ROTATION_KEYS (an empty mark is never stored)
//! count * key (33)   strictly ascending byte order, each a canonical device key
//! ```
//!
//! The value is canonical: [`load`] refuses anything the encoder would not
//! have written. A key is public data.

use std::collections::BTreeMap;

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{OwnDeviceError, StoreError};

/// The name of the record in the database.
const RECORD_NAME: &str = "own.rotation_mark.v1";
/// The only format byte this module writes and reads.
const FORMAT: u8 = 1;
/// Width of the stored count.
const COUNT_LEN: usize = 2;
/// Width of a serialized device authentication public key (type byte `0x05`
/// and the 32-byte coordinate; `DeviceAuthPublicKey::serialize`).
const KEY_LEN: usize = 33;

/// The most keys the mark holds: every key is revoked in a `DeviceList`, which
/// names at most `MAX_DEVICE_ENTRIES` keys (ADR 0014 section 2.4).
pub const MAX_ROTATION_KEYS: usize = MAX_DEVICE_ENTRIES;

/// The keys a rotation is pending for. Public data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RotationMark {
    keys: BTreeMap<[u8; KEY_LEN], DeviceAuthPublicKey>,
}

impl RotationMark {
    /// Whether the mark holds no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// How many keys the mark holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether `key` is in the mark.
    #[must_use]
    pub fn contains(&self, key: &DeviceAuthPublicKey) -> bool {
        self.keys.contains_key(&key.serialize())
    }

    /// The keys, in ascending byte order.
    pub fn keys(&self) -> impl Iterator<Item = &DeviceAuthPublicKey> {
        self.keys.values()
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + COUNT_LEN + self.keys.len() * KEY_LEN);
        out.push(FORMAT);
        // At most `MAX_ROTATION_KEYS` (checked by `join_in`), which fits.
        let count = u16::try_from(self.keys.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for bytes in self.keys.keys() {
            out.extend_from_slice(bytes);
        }
        out
    }

    fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let malformed = || StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed);
        let (header, mut rest) = record
            .split_at_checked(1 + COUNT_LEN)
            .ok_or_else(malformed)?;
        let [format, high, low] =
            <[u8; 1 + COUNT_LEN]>::try_from(header).map_err(|_| malformed())?;
        let count = usize::from(u16::from_be_bytes([high, low]));
        if format != FORMAT
            || count == 0
            || count > MAX_ROTATION_KEYS
            || rest.len() != count * KEY_LEN
        {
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

/// The stored mark, or `None` when no rotation is pending.
///
/// # Errors
///
/// [`OwnDeviceError::RotationMarkMalformed`] for a record that is not exactly what
/// this module writes (nothing is rewritten over it), [`StoreError::Sqlite`].
pub fn load(database: &Database) -> Result<Option<RotationMark>, StoreError> {
    read(database)
}

/// Joins into the mark the keys `transition` newly revoked, other than the own
/// key, inside the transaction that commits `transition` (ADR 0027 section
/// 2.8). Returns whether the mark changed: a commit that revokes nothing new
/// writes nothing.
///
/// # Errors
///
/// [`OwnDeviceError::RotationMarkMalformed`] for a stored mark that is not
/// canonical; [`OwnDeviceError::RotationMarkFull`] past a list's key cap, which a
/// real list cannot reach; [`OwnDeviceError::RotationMarkChanged`] when the stored
/// mark changed between the read and the write (the caller returns it from its
/// closure, which rolls the transaction back); [`StoreError::Sqlite`].
pub fn join_in(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
) -> Result<bool, StoreError> {
    let own_key = transition.anchor().own_key().serialize();
    let revoked: Vec<DeviceAuthPublicKey> = transition
        .newly_revoked()
        .iter()
        .map(|(_, key)| *key)
        .filter(|key| key.serialize() != own_key)
        .collect();
    if revoked.is_empty() {
        return Ok(false);
    }
    let stored = transaction.get(RECORD_NAME)?;
    let before = stored
        .as_deref()
        .map(|record| RotationMark::decode(record))
        .transpose()?
        .unwrap_or_default();
    let mut after = before.clone();
    for key in revoked {
        after.keys.insert(key.serialize(), key);
    }
    if after.keys.len() > MAX_ROTATION_KEYS {
        return Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkFull));
    }
    if after == before {
        return Ok(false);
    }
    let written = match stored.as_deref() {
        None => transaction.put_if_absent(RECORD_NAME, &after.encode())?,
        Some(held) => transaction.replace_if(RECORD_NAME, held, &after.encode())?,
    };
    if written {
        Ok(true)
    } else {
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged))
    }
}

fn read(reader: &impl RecordWriter) -> Result<Option<RotationMark>, StoreError> {
    reader
        .get(RECORD_NAME)?
        .map(|record| RotationMark::decode(&record))
        .transpose()
}

#[cfg(test)]
mod tests;
