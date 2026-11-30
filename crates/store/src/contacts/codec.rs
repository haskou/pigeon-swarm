// SPDX-License-Identifier: AGPL-3.0-only
//! The wire form of a contact record: the layout of the module documentation of
//! [`super`], written by `encode` and read back strictly by `decode`.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};

use super::checkpoint::{HeldCheckpoint, KeyAddedAt};
use super::reload_pairs::{MAX_ALLOWED_PAIRS, MAX_PINNED_PAIRS, ReloadGuard, ReloadPair};
use super::revoked::{KEY_LEN, RevokedKeys};
use super::{ContactRecord, MAX_REVOKED_KEYS, MAX_SIGNED_RECORD_BYTES, SignedRecord};
use crate::error::{ContactError, StoreError};

/// The one format byte this build writes and reads: the checkpoint, the
/// revoked keys and the optional reload guard, every held key with its
/// `added_at`. No other byte is read (no earlier layout is kept).
const FORMAT: u8 = 5;
/// The guard byte of a record with no reload guard.
const NO_GUARD: u8 = 0;
/// The guard byte of a record whose allowed and pinned pairs follow.
const GUARD: u8 = 1;
/// Width of the revoked key count and of the pinned pair count.
#[cfg(test)]
const KEY_COUNT_LEN: usize = 2;
/// Width of the allowed pair count (at most 127, so one byte).
#[cfg(test)]
const ALLOWED_COUNT_LEN: usize = 1;
/// Width of a stored version, of the floor and of an `added_at`.
#[cfg(test)]
const VERSION_LEN: usize = 8;
/// Width of the compacted count and of a stored length.
#[cfg(test)]
const LENGTH_LEN: usize = 4;
/// Width of a stored entry: the device id, the key and its `added_at`.
#[cfg(test)]
const ENTRY_LEN: usize = 1 + KEY_LEN + VERSION_LEN;
/// Bytes before the revoked key count: format, both versions, the floor, the
/// compacted count, the pin, both lengths.
#[cfg(test)]
const HEADER_LEN: usize = 1 + 3 * VERSION_LEN + LENGTH_LEN + PQ_PUBLIC_KEY_LEN + 2 * LENGTH_LEN;

impl ContactRecord {
    /// The stored form of the record.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when the checkpoint breaks a rule
    /// against the keys the record holds (`HeldCheckpoint::check`), such as a
    /// held key without an `added_at`: such a record is never written.
    pub(super) fn encode(&self) -> Result<Vec<u8>, StoreError> {
        self.checkpoint.check(self)?;
        Ok(self.write())
    }

    /// The bytes of the layout, for a record whose checkpoint was checked.
    fn write(&self) -> Vec<u8> {
        let (doc, list) = (&self.identity_doc, &self.device_list);
        let revoked = self.revoked_keys.as_slice();
        let mut out = RecordWriter::new(FORMAT);
        out.put_u64(doc.version);
        out.put_u64(list.version);
        out.put_u64(self.checkpoint.floor);
        out.put_u32(self.checkpoint.compacted_count);
        out.put(self.identity_pq.as_bytes());
        // Both lengths are at most `MAX_SIGNED_RECORD_BYTES` (checked by
        // `SignedRecord::new`), which fits a `u32`.
        out.put_u32(u32_length(&doc.bytes));
        out.put_u32(u32_length(&list.bytes));
        // At most `MAX_REVOKED_KEYS` (checked by `RevokedKeys`), which fits a
        // `u16`.
        out.put_u16(u16_count(revoked.len()));
        out.put(&doc.bytes);
        out.put(&list.bytes);
        self.put_entries(&mut out, revoked);
        if let Some(guard) = &self.reload_guard {
            out.put_u8(GUARD);
            // At most `MAX_ALLOWED_PAIRS` (127), checked by `ReloadGuard`.
            out.put_u8(u8::try_from(guard.allowed().len()).unwrap_or(u8::MAX));
            self.put_entries(&mut out, guard.allowed());
            out.put_u16(u16_count(guard.pinned().len()));
            self.put_entries(&mut out, guard.pinned());
        } else {
            out.put_u8(NO_GUARD);
        }
        out.finish()
    }

    /// Writes each pair as the device id, the serialized key and the
    /// `added_at` the checkpoint holds for it (`check` ran, so every held key
    /// has one; the 0 that cannot happen would be refused by `decode`).
    fn put_entries(&self, out: &mut RecordWriter, pairs: &[ReloadPair]) {
        for (device_id, key) in pairs {
            out.put_u8(device_id.get());
            out.put(&key.serialize());
            out.put_u64(self.checkpoint.added_at(key).unwrap_or(0));
        }
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
        let doc_version = reader.u64().map_err(layout)?;
        let list_version = reader.u64().map_err(layout)?;
        let floor = reader.u64().map_err(layout)?;
        let compacted_count = reader.u32().map_err(layout)?;
        let identity_pq =
            IdentityPqPublicKey::from_bytes(reader.take(PQ_PUBLIC_KEY_LEN).map_err(layout)?)
                .map_err(|_| malformed())?;
        let doc_len = read_length(&mut reader)?;
        let list_len = read_length(&mut reader)?;
        let revoked_count = read_count(&mut reader, MAX_REVOKED_KEYS)?;
        let doc = SignedRecord::new(doc_version, reader.take(doc_len).map_err(layout)?.to_vec())?;
        let list = SignedRecord::new(
            list_version,
            reader.take(list_len).map_err(layout)?.to_vec(),
        )?;
        let mut added_at = Vec::new();
        let revoked = read_entries(&mut reader, revoked_count, &mut added_at)?;
        let guard = match reader.u8().map_err(layout)? {
            NO_GUARD => None,
            GUARD => Some(read_reload_guard(&mut reader, &mut added_at)?),
            _ => return Err(malformed()),
        };
        reader.finish().map_err(layout)?;
        let mut record = Self::new(identity_pq, doc, list);
        record.revoked_keys = RevokedKeys::from_ascending(revoked)?;
        if let Some(guard) = guard {
            guard.fits(&record.revoked_keys)?;
            record.reload_guard = Some(guard);
        }
        let checkpoint = HeldCheckpoint::new(floor, compacted_count, added_at)?;
        checkpoint.check(&record)?;
        record.checkpoint = checkpoint;
        Ok(record)
    }
}

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::ContactMalformed)
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// A length that is at most [`MAX_SIGNED_RECORD_BYTES`].
fn u32_length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

/// A count of pairs that is at most 1024 (checked by the set that holds them),
/// which fits a `u16`.
fn u16_count(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX)
}

/// A stored length, checked against the cap before anything is read with it.
fn read_length(reader: &mut RecordReader<'_>) -> Result<usize, StoreError> {
    let length = usize::try_from(reader.u32().map_err(layout)?).map_err(|_| malformed())?;
    if length > MAX_SIGNED_RECORD_BYTES {
        return Err(malformed());
    }
    Ok(length)
}

/// A two-byte count of at most `cap`, checked before anything is read with it.
fn read_count(reader: &mut RecordReader<'_>, cap: usize) -> Result<usize, StoreError> {
    let count = usize::from(reader.u16().map_err(layout)?);
    if count <= cap {
        Ok(count)
    } else {
        Err(malformed())
    }
}

/// `count` entries, each a valid device id, a canonical device key and an
/// `added_at`, which goes to `added_at`. Each entry is read from the record,
/// so a count the record cannot hold fails at the first missing entry.
fn read_entries(
    reader: &mut RecordReader<'_>,
    count: usize,
    added_at: &mut Vec<KeyAddedAt>,
) -> Result<Vec<ReloadPair>, StoreError> {
    (0..count)
        .map(|_| {
            let device_id = reader.u8().map_err(layout)?;
            let key = reader.take(KEY_LEN).map_err(layout)?;
            let key = DeviceAuthPublicKey::from_serialized(key).map_err(|_| malformed())?;
            added_at.push((key, reader.u64().map_err(layout)?));
            Ok((DeviceId::new(device_id).map_err(|_| malformed())?, key))
        })
        .collect()
}

/// The allowed pairs and the pinned pairs of a reload guard, each count
/// checked against its cap before the pairs are read.
fn read_reload_guard(
    reader: &mut RecordReader<'_>,
    added_at: &mut Vec<KeyAddedAt>,
) -> Result<ReloadGuard, StoreError> {
    let allowed_count = usize::from(reader.u8().map_err(layout)?);
    if allowed_count > MAX_ALLOWED_PAIRS {
        return Err(malformed());
    }
    let allowed = read_entries(reader, allowed_count, added_at)?;
    let pinned_count = read_count(reader, MAX_PINNED_PAIRS)?;
    let pinned = read_entries(reader, pinned_count, added_at)?;
    ReloadGuard::from_ascending(allowed, pinned)
}

#[cfg(test)]
mod tests;
