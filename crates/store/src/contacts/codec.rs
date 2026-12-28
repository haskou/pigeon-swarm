// SPDX-License-Identifier: AGPL-3.0-only
//! The wire form of a contact record: the layout of ADR 0011 section 2.6.7
//! (module notes of `contacts.rs`), written by `encode` and read back strictly
//! in two steps: the layout, with no device key checked for canonical form
//! ([`Rows::read`]), and the check of each key ([`Rows::into_record`]). A read
//! that returns no device key stops after the first.

use std::collections::BTreeSet;

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};
use pigeon_crypto::identity_records::device_list::reload::raw::RawReloadState;
use pigeon_proto::handle_entry::MAX_HANDLE_NAME_BYTES;
use pigeon_store_charter::StoreCharter;

use super::reload_pairs::{MAX_ALLOWED_PAIRS, MAX_PINNED_PAIRS, ReloadPair};
use super::revoked::KEY_LEN;
use super::{ContactRecord, MAX_REVOKED_KEYS, MAX_SIGNED_RECORD_BYTES, SignedRecord, malformed};
#[cfg(doc)]
use crate::error::ContactError;
use crate::error::StoreError;

/// The one format byte this build writes and reads: the checkpoint, the
/// revoked keys, the optional reload guard (every held key with its `added_at`)
/// and the optional username. No other byte is read (no earlier layout is kept).
const FORMAT: u8 = 6;
/// The guard byte of a record with no reload guard.
const NO_GUARD: u8 = 0;
/// The guard byte of a record whose allowed and pinned pairs follow.
const GUARD: u8 = 1;
/// Width of the revoked key count and of the pinned pair count.
#[cfg(test)]
const KEY_COUNT_LEN: usize = 2;
/// Width of the username length (at most `MAX_HANDLE_NAME_BYTES`, so one byte).
#[cfg(test)]
const USERNAME_LENGTH_LEN: usize = 1;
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
/// compacted count, the username length, the pin, both lengths.
#[cfg(test)]
const HEADER_LEN: usize =
    1 + 3 * VERSION_LEN + LENGTH_LEN + USERNAME_LENGTH_LEN + PQ_PUBLIC_KEY_LEN + 2 * LENGTH_LEN;

/// The bytes of a stored device key, not checked for canonical form.
type RawKey = [u8; KEY_LEN];

/// The device id and the key of a stored entry.
type RawEntry = (DeviceId, RawKey);

/// The sets of a reload guard as stored, the allowed and the pinned entries.
type GuardRows = (Vec<RawEntry>, Vec<RawEntry>);

/// The fields of a stored contact record whose layout holds every rule but one: no device key was
/// checked for canonical form, and none leaves this type unchecked. The account of the contact is
/// the one its two keys name, which only the caller knows ([`Rows::into_record`]).
pub(super) struct Rows {
    identity_pq: IdentityPqPublicKey,
    identity_doc: SignedRecord,
    device_list: SignedRecord,
    state: RawReloadState,
    /// Whether the row names a revoked key or has a floor above 0.
    shows_a_removed_device: bool,
    username: Option<HandleName>,
}

impl Rows {
    /// The fields of `record`, every length and count checked against its cap before anything is
    /// read with it.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] for a record that is not exactly the layout (a format
    /// byte, a length or a count over its cap, a key of another type, a username that is not
    /// canonical, a byte missing or left over) and for sets or a checkpoint that break a rule of
    /// the stored state (order, caps, a key in two sets, a floor above a revoked key, ...). A
    /// device key that is not canonical is the one fault it does not see.
    pub(super) fn read(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
        let doc_version = reader.u64().map_err(layout)?;
        let list_version = reader.u64().map_err(layout)?;
        let floor = reader.u64().map_err(layout)?;
        let compacted_count = reader.u32().map_err(layout)?;
        let username_len = read_username_length(&mut reader)?;
        let identity_pq =
            IdentityPqPublicKey::from_bytes(reader.take(PQ_PUBLIC_KEY_LEN).map_err(layout)?)
                .map_err(|_| malformed())?;
        let doc_len = read_length(&mut reader)?;
        let list_len = read_length(&mut reader)?;
        let revoked_count = read_count(&mut reader, MAX_REVOKED_KEYS)?;
        let identity_doc =
            SignedRecord::new(doc_version, reader.take(doc_len).map_err(layout)?.to_vec())?;
        let device_list = SignedRecord::new(
            list_version,
            reader.take(list_len).map_err(layout)?.to_vec(),
        )?;
        let username = read_username(&mut reader, username_len)?;
        let mut added_at = Vec::new();
        let revoked = read_entries(&mut reader, revoked_count, &mut added_at)?;
        let guard = match reader.u8().map_err(layout)? {
            NO_GUARD => None,
            GUARD => Some(read_reload_guard(&mut reader, &mut added_at)?),
            _ => return Err(malformed()),
        };
        reader.finish().map_err(layout)?;
        let shows_a_removed_device = !revoked.is_empty() || floor > 0;
        let state = RawReloadState::from_rows(
            revoked,
            guard,
            floor,
            compacted_count,
            &added_at,
            &StoreCharter::mint(),
        )
        .map_err(|_| malformed())?;
        Ok(Self {
            identity_pq,
            identity_doc,
            device_list,
            state,
            shows_a_removed_device,
            username,
        })
    }

    /// Whether the record shows that a device of the contact was removed: a revoked key, or a
    /// floor above 0, which is all that is left of a revoked key once its entry was dropped.
    pub(super) const fn shows_a_removed_device(&self) -> bool {
        self.shows_a_removed_device
    }

    /// The `IdentityDoc` the record holds.
    pub(super) const fn identity_doc(&self) -> &SignedRecord {
        &self.identity_doc
    }

    /// The ML-DSA-87 key the record is pinned to.
    pub(super) const fn identity_pq(&self) -> &IdentityPqPublicKey {
        &self.identity_pq
    }

    /// The username the record holds.
    pub(super) fn into_username(self) -> Option<HandleName> {
        self.username
    }

    /// The ML-DSA-87 key and the `IdentityDoc` of the record, moved out.
    pub(super) fn into_identity(self) -> (IdentityPqPublicKey, SignedRecord) {
        (self.identity_pq, self.identity_doc)
    }

    /// The revoked keys whose device address hash is in `held`, each checked for canonical form;
    /// no other key is.
    pub(super) fn revoked_in(
        &self,
        held: &BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>,
    ) -> Vec<DeviceAuthPublicKey> {
        self.state.revoked_in(held)
    }

    /// The contact of `account_id` these fields hold, each device key checked for canonical form
    /// once.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] for a device key that is not canonical.
    pub(super) fn into_record(self, account_id: &AccountId) -> Result<ContactRecord, StoreError> {
        let state = self.state.checked(account_id).map_err(|_| malformed())?;
        Ok(ContactRecord {
            identity_pq: self.identity_pq,
            identity_doc: self.identity_doc,
            device_list: self.device_list,
            state,
            username: self.username,
        })
    }
}

/// A stored entry as the layout writes it: the device id, the key and the `added_at`.
pub(super) type Entry = (DeviceId, DeviceAuthPublicKey, u64);

/// What the layout writes of a contact record, as plain values: the one writer of the layout, for
/// the encoder of a record and for the rows the tests plant.
pub(super) struct RowFields<'a> {
    pub(super) identity_pq: &'a IdentityPqPublicKey,
    pub(super) identity_doc: &'a SignedRecord,
    pub(super) device_list: &'a SignedRecord,
    pub(super) floor: u64,
    pub(super) compacted_count: u32,
    pub(super) revoked: &'a [Entry],
    /// The allowed and the pinned entries of the guard, `None` for a record with no guard.
    pub(super) guard: Option<(&'a [Entry], &'a [Entry])>,
    /// The username bytes as the row holds them: a state made by the store holds a canonical
    /// name, a planted row may hold any bytes.
    pub(super) username: &'a [u8],
}

impl RowFields<'_> {
    /// The row. Counts and lengths are the caller's: a state made by the store holds them within
    /// their caps, and a planted row may break them on purpose.
    pub(super) fn write(&self) -> Vec<u8> {
        let (doc, list) = (self.identity_doc, self.device_list);
        let mut out = RecordWriter::new(FORMAT);
        out.put_u64(doc.version);
        out.put_u64(list.version);
        out.put_u64(self.floor);
        out.put_u32(self.compacted_count);
        out.put_u8(u8_length(self.username));
        out.put(self.identity_pq.as_bytes());
        // Both lengths are at most `MAX_SIGNED_RECORD_BYTES` (checked by
        // `SignedRecord::new`), which fits a `u32`.
        out.put_u32(u32_length(&doc.bytes));
        out.put_u32(u32_length(&list.bytes));
        out.put_u16(u16_count(self.revoked.len()));
        out.put(&doc.bytes);
        out.put(&list.bytes);
        out.put(self.username);
        put_entries(&mut out, self.revoked);
        if let Some((allowed, pinned)) = self.guard {
            out.put_u8(GUARD);
            out.put_u8(u8::try_from(allowed.len()).unwrap_or(u8::MAX));
            put_entries(&mut out, allowed);
            out.put_u16(u16_count(pinned.len()));
            put_entries(&mut out, pinned);
        } else {
            out.put_u8(NO_GUARD);
        }
        out.finish()
    }
}

/// Writes each entry as the device id, the serialized key and the `added_at`.
fn put_entries(out: &mut RecordWriter, entries: &[Entry]) {
    for (device_id, key, added_at) in entries {
        out.put_u8(device_id.get());
        out.put(&key.serialize());
        out.put_u64(*added_at);
    }
}

impl ContactRecord {
    /// The stored form of the record: its state is canonical by construction, so every held key
    /// has the `added_at` the layout needs and every count is within its cap.
    pub(super) fn encode(&self) -> Vec<u8> {
        let checkpoint = self.state.checkpoint();
        let entries = |pairs: &[ReloadPair]| -> Vec<Entry> {
            pairs
                .iter()
                .map(|(device_id, key)| (*device_id, *key, checkpoint.added_at(key).unwrap_or(0)))
                .collect()
        };
        let revoked = entries(self.state.revocations().entries());
        let guard = self
            .state
            .guard()
            .map(|guard| (entries(guard.allowed()), entries(guard.pinned())));
        RowFields {
            identity_pq: &self.identity_pq,
            identity_doc: &self.identity_doc,
            device_list: &self.device_list,
            floor: checkpoint.floor(),
            compacted_count: checkpoint.compacted_count(),
            revoked: &revoked,
            guard: guard
                .as_ref()
                .map(|(allowed, pinned)| (allowed.as_slice(), pinned.as_slice())),
            username: self.username.as_ref().map_or(&[], HandleName::as_bytes),
        }
        .write()
    }

    /// The contact of `account_id` that `record` stores.
    ///
    /// # Errors
    ///
    /// As [`Rows::read`] and [`Rows::into_record`].
    pub(super) fn decode(record: &[u8], account_id: &AccountId) -> Result<Self, StoreError> {
        Rows::read(record)?.into_record(account_id)
    }
}

/// The fields of a contact row as plain values, for the tests that plant a row no writer of the
/// store would produce (a set out of order, a key in two sets, a guard that does not fit its
/// list): the load path alone decides whether the row reads back. Written by the one writer of
/// the layout.
#[cfg(feature = "test-support")]
#[derive(Clone)]
pub struct PlantedRow {
    /// The ML-DSA-87 key the row is pinned to.
    pub identity_pq: IdentityPqPublicKey,
    /// The `IdentityDoc` of the row.
    pub identity_doc: SignedRecord,
    /// The `DeviceList` of the row.
    pub device_list: SignedRecord,
    /// The stored floor.
    pub floor: u64,
    /// The stored compacted count.
    pub compacted_count: u32,
    /// The revoked entries, each with its `added_at`.
    pub revoked: Vec<Entry>,
    /// The allowed and pinned entries of the guard, `None` for a row with no guard.
    pub guard: Option<(Vec<Entry>, Vec<Entry>)>,
    /// The bytes the row holds as the username, empty for a row with none; not checked.
    pub username: Vec<u8>,
}

#[cfg(feature = "test-support")]
impl PlantedRow {
    /// The fields of `record`, to change before they are planted.
    #[must_use]
    pub fn of(record: &ContactRecord) -> Self {
        let state = record.reload_state();
        let checkpoint = state.checkpoint();
        let entries = |pairs: &[ReloadPair]| -> Vec<Entry> {
            pairs
                .iter()
                .map(|(device_id, key)| (*device_id, *key, checkpoint.added_at(key).unwrap_or(0)))
                .collect()
        };
        Self {
            identity_pq: record.identity_pq.clone(),
            identity_doc: record.identity_doc.clone(),
            device_list: record.device_list.clone(),
            floor: checkpoint.floor(),
            compacted_count: checkpoint.compacted_count(),
            revoked: entries(state.revocations().entries()),
            guard: state
                .guard()
                .map(|guard| (entries(guard.allowed()), entries(guard.pinned()))),
            username: record
                .username
                .as_ref()
                .map_or_else(Vec::new, |name| name.as_bytes().to_vec()),
        }
    }

    /// The row as the layout writes it.
    pub(super) fn write(&self) -> Vec<u8> {
        RowFields {
            identity_pq: &self.identity_pq,
            identity_doc: &self.identity_doc,
            device_list: &self.device_list,
            floor: self.floor,
            compacted_count: self.compacted_count,
            revoked: &self.revoked,
            guard: self
                .guard
                .as_ref()
                .map(|(allowed, pinned)| (allowed.as_slice(), pinned.as_slice())),
            username: &self.username,
        }
        .write()
    }
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// A length that is at most [`MAX_SIGNED_RECORD_BYTES`].
fn u32_length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

/// The length of the username bytes, at most `MAX_HANDLE_NAME_BYTES` (a canonical name), which
/// fits a `u8`; a planted row may hold more, and the length then saturates.
fn u8_length(bytes: &[u8]) -> u8 {
    u8::try_from(bytes.len()).unwrap_or(u8::MAX)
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

/// The stored length of the username, checked against the cap of a canonical name before
/// anything is read with it; 0 is no username.
fn read_username_length(reader: &mut RecordReader<'_>) -> Result<usize, StoreError> {
    let length = usize::from(reader.u8().map_err(layout)?);
    if length > MAX_HANDLE_NAME_BYTES {
        return Err(malformed());
    }
    Ok(length)
}

/// The username of `length` bytes, which must be one canonical name (never normalised, ADR 0030
/// section 1); none for length 0.
fn read_username(
    reader: &mut RecordReader<'_>,
    length: usize,
) -> Result<Option<HandleName>, StoreError> {
    if length == 0 {
        return Ok(None);
    }
    let bytes = reader.take(length).map_err(layout)?;
    HandleName::from_canonical(bytes)
        .map(Some)
        .map_err(|_| malformed())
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

/// `count` entries, each a valid device id, the bytes of a device key and an
/// `added_at`, which goes to `added_at`. Each entry is read from the record,
/// so a count the record cannot hold fails at the first missing entry.
fn read_entries(
    reader: &mut RecordReader<'_>,
    count: usize,
    added_at: &mut Vec<(RawKey, u64)>,
) -> Result<Vec<RawEntry>, StoreError> {
    (0..count)
        .map(|_| {
            let device_id = reader.u8().map_err(layout)?;
            let key = reader.take(KEY_LEN).map_err(layout)?;
            let key: RawKey = key.try_into().map_err(|_| malformed())?;
            added_at.push((key, reader.u64().map_err(layout)?));
            Ok((DeviceId::new(device_id).map_err(|_| malformed())?, key))
        })
        .collect()
}

/// The allowed pairs and the pinned pairs of a reload guard, each count
/// checked against its cap before the pairs are read.
fn read_reload_guard(
    reader: &mut RecordReader<'_>,
    added_at: &mut Vec<(RawKey, u64)>,
) -> Result<GuardRows, StoreError> {
    let allowed_count = usize::from(reader.u8().map_err(layout)?);
    if allowed_count > MAX_ALLOWED_PAIRS {
        return Err(malformed());
    }
    let allowed = read_entries(reader, allowed_count, added_at)?;
    let pinned_count = read_count(reader, MAX_PINNED_PAIRS)?;
    let pinned = read_entries(reader, pinned_count, added_at)?;
    Ok((allowed, pinned))
}

#[cfg(test)]
mod tests;
