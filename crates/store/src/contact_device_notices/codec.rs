// SPDX-License-Identifier: AGPL-3.0-only
//! The notices record of one contact and its strict decoding (layout in the
//! module documentation of `contact_device_notices`). Pure functions, no I/O.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::DEVICE_AUTH_PUBLIC_KEY_BYTES;

use crate::contacts::MAX_REVOKED_KEYS;
use crate::error::{ContactError, StoreError};

/// Format byte of the record.
const FORMAT: u8 = 0x02;
/// Subject byte of a notice that names a device: its id and key follow.
const DEVICE_SUBJECT: u8 = 0x01;
/// Subject byte of the aggregate notice: a count of removed devices follows.
const AGGREGATE_SUBJECT: u8 = 0x02;
/// Bytes before the first entry: the format byte and the count.
const HEADER_LEN: usize = 1 + 2;
/// Bytes of one notice that names a device: subject, id, key, raised-at time.
const DEVICE_ENTRY_LEN: usize = 1 + 1 + DEVICE_AUTH_PUBLIC_KEY_BYTES + 8;
/// Bytes of the aggregate notice: subject, count, raised-at time.
const AGGREGATE_ENTRY_LEN: usize = 1 + 4 + 8;

/// Most entries a record holds: a notice for each key of the revoked set and
/// the one aggregate (spec section 3.10.4 point 6.6).
pub(super) const MAX_ENTRIES: usize = MAX_REVOKED_KEYS + 1;

// The count is stored in two bytes.
const _: () = assert!(MAX_ENTRIES <= u16::MAX as usize);

/// One pending notice of a contact that names the device that was removed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Entry {
    pub(super) device_id: DeviceId,
    pub(super) key: DeviceAuthPublicKey,
    pub(super) raised_at_unix_seconds: u64,
}

/// The aggregate notice of a contact: how many removed devices it counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Aggregate {
    /// At least 1; saturates at `u32::MAX`.
    pub(super) count: u32,
    pub(super) raised_at_unix_seconds: u64,
}

/// Everything one record holds: the notices that name a device, in strictly
/// ascending order of the serialized key, and at most one aggregate.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(super) struct Notices {
    pub(super) devices: Vec<Entry>,
    pub(super) aggregate: Option<Aggregate>,
}

impl Notices {
    /// Whether the record would hold nothing: then it is deleted, not written.
    pub(super) const fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.aggregate.is_none()
    }
}

/// The record that holds `notices`: device notices in strictly ascending key
/// order, at most `MAX_REVOKED_KEYS` of them, an aggregate count of at least
/// 1, not empty (the writer checks all of it first). The aggregate goes last.
pub(super) fn encode(notices: &Notices) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(FORMAT);
    let entries = notices.devices.len() + usize::from(notices.aggregate.is_some());
    // At most `MAX_ENTRIES`, which fits two bytes (asserted above).
    let count = u16::try_from(entries).unwrap_or(u16::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in &notices.devices {
        out.push(DEVICE_SUBJECT);
        out.push(entry.device_id.get());
        out.extend_from_slice(&entry.key.serialize());
        out.extend_from_slice(&entry.raised_at_unix_seconds.to_be_bytes());
    }
    if let Some(aggregate) = notices.aggregate {
        out.push(AGGREGATE_SUBJECT);
        out.extend_from_slice(&aggregate.count.to_be_bytes());
        out.extend_from_slice(&aggregate.raised_at_unix_seconds.to_be_bytes());
    }
    out
}

/// Reads a record back, refusing anything [`encode`] would not have written:
/// another format byte; a count of zero or above `MAX_ENTRIES`; a length that
/// is neither the count of device notices nor that count with the aggregate
/// last (checked before an entry is read); another subject byte; an aggregate
/// that is not last, a second one, or a count of zero; more than
/// `MAX_REVOKED_KEYS` device notices; a device id out of range, a key that is
/// not canonical, keys that are not strictly ascending.
pub(super) fn decode(record: &[u8]) -> Result<Notices, StoreError> {
    let (header, body) = record.split_at_checked(HEADER_LEN).ok_or_else(malformed)?;
    let &[format, count_high, count_low] = header else {
        return Err(malformed());
    };
    let count = usize::from(u16::from_be_bytes([count_high, count_low]));
    if format != FORMAT || !(1..=MAX_ENTRIES).contains(&count) {
        return Err(malformed());
    }
    let (device_body, aggregate) = split_aggregate(body, count)?;
    let device_entries = device_body.as_chunks::<DEVICE_ENTRY_LEN>().0;
    if device_entries.len() > MAX_REVOKED_KEYS {
        return Err(malformed());
    }
    let mut devices: Vec<Entry> = Vec::new();
    for bytes in device_entries {
        let entry = read_device_entry(bytes)?;
        let ascending = devices
            .last()
            .is_none_or(|last| last.key.serialize() < entry.key.serialize());
        if !ascending {
            return Err(malformed());
        }
        devices.push(entry);
    }
    Ok(Notices { devices, aggregate })
}

/// Splits `body`, of `count` entries (at least 1), into the device notices and
/// the aggregate: the length says whether the last entry is the aggregate, and
/// only the last one may be, so a second one or one not last is refused.
fn split_aggregate(body: &[u8], count: usize) -> Result<(&[u8], Option<Aggregate>), StoreError> {
    if count.checked_mul(DEVICE_ENTRY_LEN) == Some(body.len()) {
        return Ok((body, None));
    }
    let with_aggregate = count
        .checked_sub(1)
        .and_then(|devices| devices.checked_mul(DEVICE_ENTRY_LEN))
        .and_then(|devices| devices.checked_add(AGGREGATE_ENTRY_LEN));
    if with_aggregate != Some(body.len()) {
        return Err(malformed());
    }
    let (devices, last) = body
        .split_at_checked(body.len() - AGGREGATE_ENTRY_LEN)
        .ok_or_else(malformed)?;
    Ok((devices, Some(read_aggregate(last)?)))
}

/// One device notice of exactly [`DEVICE_ENTRY_LEN`] bytes.
fn read_device_entry(bytes: &[u8]) -> Result<Entry, StoreError> {
    let (&subject, rest) = bytes.split_first().ok_or_else(malformed)?;
    let (id, rest) = rest.split_first().ok_or_else(malformed)?;
    let (key_bytes, time) = rest
        .split_at_checked(DEVICE_AUTH_PUBLIC_KEY_BYTES)
        .ok_or_else(malformed)?;
    if subject != DEVICE_SUBJECT {
        return Err(malformed());
    }
    let key = DeviceAuthPublicKey::from_serialized(key_bytes).map_err(|_| malformed())?;
    // One key has one encoding: what parsed must serialize to the same bytes.
    if key.serialize().as_slice() != key_bytes {
        return Err(malformed());
    }
    Ok(Entry {
        device_id: DeviceId::new(*id).map_err(|_| malformed())?,
        key,
        raised_at_unix_seconds: u64::from_be_bytes(time.try_into().map_err(|_| malformed())?),
    })
}

/// The aggregate notice of exactly [`AGGREGATE_ENTRY_LEN`] bytes.
fn read_aggregate(bytes: &[u8]) -> Result<Aggregate, StoreError> {
    let (&subject, rest) = bytes.split_first().ok_or_else(malformed)?;
    let (count, time) = rest.split_at_checked(4).ok_or_else(malformed)?;
    let count = u32::from_be_bytes(count.try_into().map_err(|_| malformed())?);
    if subject != AGGREGATE_SUBJECT || count == 0 {
        return Err(malformed());
    }
    Ok(Aggregate {
        count,
        raised_at_unix_seconds: u64::from_be_bytes(time.try_into().map_err(|_| malformed())?),
    })
}

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::ContactDeviceNoticesMalformed)
}
