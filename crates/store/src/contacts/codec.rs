// SPDX-License-Identifier: AGPL-3.0-only
//! The wire form of a contact record: the layout of the module documentation of
//! [`super`], written by `encode` and read back strictly by `decode`.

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
const KEY_COUNT_LEN: usize = 2;
/// Width of the allowed pair count (at most 127, so one byte).
const ALLOWED_COUNT_LEN: usize = 1;
/// Width of a stored version, of the floor and of an `added_at`.
const VERSION_LEN: usize = 8;
/// Width of the compacted count and of a stored length.
const LENGTH_LEN: usize = 4;
/// Width of a stored entry: the device id, the key and its `added_at`.
const ENTRY_LEN: usize = 1 + KEY_LEN + VERSION_LEN;
/// Bytes before the revoked key count: format, both versions, the floor, the
/// compacted count, the pin, both lengths.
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
        let mut out = Vec::with_capacity(
            HEADER_LEN
                + KEY_COUNT_LEN
                + 1
                + ALLOWED_COUNT_LEN
                + KEY_COUNT_LEN
                + doc.bytes.len()
                + list.bytes.len()
                + revoked.len() * ENTRY_LEN,
        );
        out.push(FORMAT);
        out.extend_from_slice(&doc.version.to_be_bytes());
        out.extend_from_slice(&list.version.to_be_bytes());
        out.extend_from_slice(&self.checkpoint.floor.to_be_bytes());
        out.extend_from_slice(&self.checkpoint.compacted_count.to_be_bytes());
        out.extend_from_slice(self.identity_pq.as_bytes());
        // Both lengths are at most `MAX_SIGNED_RECORD_BYTES` (checked by
        // `SignedRecord::new`), which fits a `u32`.
        out.extend_from_slice(&u32_length(&doc.bytes).to_be_bytes());
        out.extend_from_slice(&u32_length(&list.bytes).to_be_bytes());
        // At most `MAX_REVOKED_KEYS` (checked by `RevokedKeys`), which fits a
        // `u16`.
        out.extend_from_slice(&u16_count(revoked.len()).to_be_bytes());
        out.extend_from_slice(&doc.bytes);
        out.extend_from_slice(&list.bytes);
        self.push_entries(&mut out, revoked);
        if let Some(guard) = &self.reload_guard {
            out.push(GUARD);
            // At most `MAX_ALLOWED_PAIRS` (127), checked by `ReloadGuard`.
            out.push(u8::try_from(guard.allowed().len()).unwrap_or(u8::MAX));
            self.push_entries(&mut out, guard.allowed());
            out.extend_from_slice(&u16_count(guard.pinned().len()).to_be_bytes());
            self.push_entries(&mut out, guard.pinned());
        } else {
            out.push(NO_GUARD);
        }
        out
    }

    /// Writes each pair as the device id, the serialized key and the
    /// `added_at` the checkpoint holds for it (`check` ran, so every held key
    /// has one; the 0 that cannot happen would be refused by `decode`).
    fn push_entries(&self, out: &mut Vec<u8>, pairs: &[ReloadPair]) {
        for (device_id, key) in pairs {
            out.push(device_id.get());
            out.extend_from_slice(&key.serialize());
            let added_at = self.checkpoint.added_at(key).unwrap_or(0);
            out.extend_from_slice(&added_at.to_be_bytes());
        }
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader(record);
        if reader.take_byte()? != FORMAT {
            return Err(malformed());
        }
        let doc_version = reader.take_u64()?;
        let list_version = reader.take_u64()?;
        let floor = reader.take_u64()?;
        let compacted_count = reader.take_u32()?;
        let identity_pq = IdentityPqPublicKey::from_bytes(reader.take(PQ_PUBLIC_KEY_LEN)?)
            .map_err(|_| malformed())?;
        let doc_len = reader.take_length()?;
        let list_len = reader.take_length()?;
        let revoked_count = reader.take_count(MAX_REVOKED_KEYS)?;
        let doc = SignedRecord::new(doc_version, reader.take(doc_len)?.to_vec())?;
        let list = SignedRecord::new(list_version, reader.take(list_len)?.to_vec())?;
        let mut added_at = Vec::new();
        let revoked = reader.take_entries(revoked_count, &mut added_at)?;
        let guard = match reader.take_byte()? {
            NO_GUARD => None,
            GUARD => Some(reader.take_reload_guard(&mut added_at)?),
            _ => return Err(malformed()),
        };
        reader.finish()?;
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

/// A length that is at most [`MAX_SIGNED_RECORD_BYTES`].
fn u32_length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

/// A count of pairs that is at most 1024 (checked by the set that holds them),
/// which fits a `u16`.
fn u16_count(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX)
}

/// Reads the fields of a record front to back; every shortfall is the same
/// error.
struct Reader<'record>(&'record [u8]);

impl<'record> Reader<'record> {
    fn take(&mut self, len: usize) -> Result<&'record [u8], StoreError> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(malformed())?;
        self.0 = rest;
        Ok(taken)
    }

    fn take_byte(&mut self) -> Result<u8, StoreError> {
        self.take(1)?.first().copied().ok_or(malformed())
    }

    fn take_u64(&mut self) -> Result<u64, StoreError> {
        let bytes =
            <[u8; VERSION_LEN]>::try_from(self.take(VERSION_LEN)?).map_err(|_| malformed())?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn take_u32(&mut self) -> Result<u32, StoreError> {
        let bytes =
            <[u8; LENGTH_LEN]>::try_from(self.take(LENGTH_LEN)?).map_err(|_| malformed())?;
        Ok(u32::from_be_bytes(bytes))
    }

    /// A stored length, checked against the cap before anything is read with
    /// it.
    fn take_length(&mut self) -> Result<usize, StoreError> {
        let len = usize::try_from(self.take_u32()?).map_err(|_| malformed())?;
        if len > MAX_SIGNED_RECORD_BYTES {
            return Err(malformed());
        }
        Ok(len)
    }

    /// A two-byte count of at most `cap`, checked before anything is read with
    /// it.
    fn take_count(&mut self, cap: usize) -> Result<usize, StoreError> {
        let bytes =
            <[u8; KEY_COUNT_LEN]>::try_from(self.take(KEY_COUNT_LEN)?).map_err(|_| malformed())?;
        let count = usize::from(u16::from_be_bytes(bytes));
        if count <= cap {
            Ok(count)
        } else {
            Err(malformed())
        }
    }

    /// `count` entries, each a valid device id, a canonical device key and an
    /// `added_at`, which goes to `added_at`. The bytes of all of them are taken
    /// first, so a count the record cannot hold is refused before anything is
    /// allocated.
    fn take_entries(
        &mut self,
        count: usize,
        added_at: &mut Vec<KeyAddedAt>,
    ) -> Result<Vec<ReloadPair>, StoreError> {
        let width = count.checked_mul(ENTRY_LEN).ok_or(malformed())?;
        let (chunks, _) = self.take(width)?.as_chunks::<ENTRY_LEN>();
        chunks
            .iter()
            .map(|chunk| {
                let (device_id, rest) = chunk.split_first().ok_or(malformed())?;
                let (key, version) = rest.split_at_checked(KEY_LEN).ok_or(malformed())?;
                let key = DeviceAuthPublicKey::from_serialized(key).map_err(|_| malformed())?;
                let version = <[u8; VERSION_LEN]>::try_from(version).map_err(|_| malformed())?;
                added_at.push((key, u64::from_be_bytes(version)));
                Ok((DeviceId::new(*device_id).map_err(|_| malformed())?, key))
            })
            .collect()
    }

    /// The allowed pairs and the pinned pairs of a reload guard, each count
    /// checked against its cap before the pairs are read.
    fn take_reload_guard(
        &mut self,
        added_at: &mut Vec<KeyAddedAt>,
    ) -> Result<ReloadGuard, StoreError> {
        let allowed_count = usize::from(self.take_byte()?);
        if allowed_count > MAX_ALLOWED_PAIRS {
            return Err(malformed());
        }
        let allowed = self.take_entries(allowed_count, added_at)?;
        let pinned_count = self.take_count(MAX_PINNED_PAIRS)?;
        let pinned = self.take_entries(pinned_count, added_at)?;
        ReloadGuard::from_ascending(allowed, pinned)
    }

    /// Nothing may follow the last field.
    fn finish(self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}

#[cfg(test)]
mod tests;
