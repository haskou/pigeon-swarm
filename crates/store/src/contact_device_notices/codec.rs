// SPDX-License-Identifier: AGPL-3.0-only
//! The notices record of one contact and its strict decoding (layout in the
//! module documentation of `contact_device_notices`), in two steps: the layout,
//! with no device key checked for canonical form ([`RawNotices::parse`]), and
//! the check of each key ([`RawNotices::checked`]). Pure functions, no I/O.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::DEVICE_AUTH_PUBLIC_KEY_BYTES;
use pigeon_proto::mailbox_v1::limits::CURVE25519_KEY_TYPE;

use crate::contacts::MAX_REVOKED_KEYS;
use crate::error::{ContactError, StoreError};

/// Format byte of the record.
const FORMAT: u8 = 0x02;
/// Subject byte of a notice that names a device: its id and key follow.
const DEVICE_SUBJECT: u8 = 0x01;
/// Subject byte of the aggregate notice: a count of removed devices follows.
const AGGREGATE_SUBJECT: u8 = 0x02;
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
    let mut out = RecordWriter::new(FORMAT);
    let entries = notices.devices.len() + usize::from(notices.aggregate.is_some());
    // At most `MAX_ENTRIES`, which fits two bytes (asserted above).
    out.put_u16(u16::try_from(entries).unwrap_or(u16::MAX));
    for entry in &notices.devices {
        out.put_u8(DEVICE_SUBJECT);
        out.put_u8(entry.device_id.get());
        out.put(&entry.key.serialize());
        out.put_u64(entry.raised_at_unix_seconds);
    }
    if let Some(aggregate) = notices.aggregate {
        out.put_u8(AGGREGATE_SUBJECT);
        out.put_u32(aggregate.count);
        out.put_u64(aggregate.raised_at_unix_seconds);
    }
    out.finish()
}

/// Reads a record back: the layout ([`RawNotices::parse`]), then each key it
/// holds ([`RawNotices::checked`]).
pub(super) fn decode(record: &[u8]) -> Result<Notices, StoreError> {
    RawNotices::parse(record)?.checked()
}

/// One device notice whose key was not checked for canonical form.
struct RawEntry {
    device_id: DeviceId,
    key: [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES],
    raised_at_unix_seconds: u64,
}

/// A record whose layout was checked and whose keys were not.
pub(super) struct RawNotices {
    devices: Vec<RawEntry>,
    aggregate: Option<Aggregate>,
}

impl RawNotices {
    /// The first step of a read, refusing anything [`encode`] would not have
    /// written but a key that is not canonical: another format byte; a count of
    /// zero or above `MAX_ENTRIES`; a length that is neither the count of device
    /// notices nor that count with the aggregate last (checked before an entry
    /// is read); another subject byte; an aggregate that is not last, a second
    /// one, or a count of zero; more than `MAX_REVOKED_KEYS` device notices; a
    /// device id out of range, a key of another type, keys that are not strictly
    /// ascending.
    pub(super) fn parse(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
        let count = usize::from(reader.u16().map_err(layout)?);
        if !(1..=MAX_ENTRIES).contains(&count) {
            return Err(malformed());
        }
        let device_count = count - usize::from(has_aggregate(reader.rest().len(), count)?);
        if device_count > MAX_REVOKED_KEYS {
            return Err(malformed());
        }
        let mut devices: Vec<RawEntry> = Vec::new();
        for _ in 0..device_count {
            let entry = read_device_entry(&mut reader)?;
            if devices.last().is_some_and(|last| last.key >= entry.key) {
                return Err(malformed());
            }
            devices.push(entry);
        }
        let aggregate = if device_count < count {
            Some(read_aggregate(&mut reader)?)
        } else {
            None
        };
        reader.finish().map_err(layout)?;
        Ok(Self { devices, aggregate })
    }

    /// The keys of the notices that name a device, each with its time, and the aggregate, with no
    /// key checked: for a read that gives no key to its caller.
    pub(super) fn into_unchecked(
        self,
    ) -> (
        Vec<([u8; DEVICE_AUTH_PUBLIC_KEY_BYTES], u64)>,
        Option<Aggregate>,
    ) {
        let devices = self
            .devices
            .into_iter()
            .map(|raw| (raw.key, raw.raised_at_unix_seconds))
            .collect();
        (devices, self.aggregate)
    }

    /// The second step of a read: the notices, each key checked for canonical
    /// form once (the layout holds no key twice). The first that fails refuses
    /// the record.
    pub(super) fn checked(self) -> Result<Notices, StoreError> {
        let devices = self
            .devices
            .into_iter()
            .map(|raw| {
                Ok(Entry {
                    device_id: raw.device_id,
                    key: DeviceAuthPublicKey::from_serialized(&raw.key).map_err(|_| malformed())?,
                    raised_at_unix_seconds: raw.raised_at_unix_seconds,
                })
            })
            .collect::<Result<_, StoreError>>()?;
        Ok(Notices {
            devices,
            aggregate: self.aggregate,
        })
    }
}

/// Whether the last of `count` entries (at least 1) is the aggregate: the
/// `body_len` bytes after the count say it, and only the last one may be, so a
/// second one or one not last is refused.
fn has_aggregate(body_len: usize, count: usize) -> Result<bool, StoreError> {
    if count.checked_mul(DEVICE_ENTRY_LEN) == Some(body_len) {
        return Ok(false);
    }
    let with_aggregate = count
        .checked_sub(1)
        .and_then(|devices| devices.checked_mul(DEVICE_ENTRY_LEN))
        .and_then(|devices| devices.checked_add(AGGREGATE_ENTRY_LEN));
    if with_aggregate == Some(body_len) {
        Ok(true)
    } else {
        Err(malformed())
    }
}

/// One device notice of exactly [`DEVICE_ENTRY_LEN`] bytes.
fn read_device_entry(reader: &mut RecordReader<'_>) -> Result<RawEntry, StoreError> {
    if reader.u8().map_err(layout)? != DEVICE_SUBJECT {
        return Err(malformed());
    }
    let device_id = DeviceId::new(reader.u8().map_err(layout)?).map_err(|_| malformed())?;
    let key: [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES] = reader
        .take(DEVICE_AUTH_PUBLIC_KEY_BYTES)
        .map_err(layout)?
        .try_into()
        .map_err(|_| malformed())?;
    if key[0] != CURVE25519_KEY_TYPE {
        return Err(malformed());
    }
    Ok(RawEntry {
        device_id,
        key,
        raised_at_unix_seconds: reader.u64().map_err(layout)?,
    })
}

/// The aggregate notice of exactly [`AGGREGATE_ENTRY_LEN`] bytes.
fn read_aggregate(reader: &mut RecordReader<'_>) -> Result<Aggregate, StoreError> {
    let subject = reader.u8().map_err(layout)?;
    let count = reader.u32().map_err(layout)?;
    if subject != AGGREGATE_SUBJECT || count == 0 {
        return Err(malformed());
    }
    Ok(Aggregate {
        count,
        raised_at_unix_seconds: reader.u64().map_err(layout)?,
    })
}

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::ContactDeviceNoticesMalformed)
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}
