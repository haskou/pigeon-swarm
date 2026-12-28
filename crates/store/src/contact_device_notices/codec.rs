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
const FORMAT: u8 = 0x03;
/// Subject byte of a notice that names a device: its id and key follow.
const DEVICE_SUBJECT: u8 = 0x01;
/// Subject byte of the count of removed devices that no notice names.
const REMOVED_COUNT_SUBJECT: u8 = 0x02;
/// Subject byte of the count of added devices.
const ADDED_COUNT_SUBJECT: u8 = 0x03;
/// Bytes of one notice that names a device: subject, id, key, raised-at time.
const DEVICE_ENTRY_LEN: usize = 1 + 1 + DEVICE_AUTH_PUBLIC_KEY_BYTES + 8;
/// Bytes of an aggregate: subject, count, raised-at time.
const AGGREGATE_ENTRY_LEN: usize = 1 + 4 + 8;

/// Most aggregates a record holds: one of the removed and one of the added
/// devices.
const MAX_AGGREGATES: usize = 2;

/// Most entries a record holds: a notice for each key of the revoked set and
/// the aggregates (spec section 3.10.4 point 6.6).
pub(super) const MAX_ENTRIES: usize = MAX_REVOKED_KEYS + MAX_AGGREGATES;

// The count is stored in two bytes.
const _: () = assert!(MAX_ENTRIES <= u16::MAX as usize);

/// One pending notice of a contact that names the device that was removed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Entry {
    pub(super) device_id: DeviceId,
    pub(super) key: DeviceAuthPublicKey,
    pub(super) raised_at_unix_seconds: u64,
}

/// An aggregate of a contact: how many devices of one kind it counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Aggregate {
    /// At least 1; saturates at `u32::MAX`.
    pub(super) count: u32,
    /// The time of the last device it counted.
    pub(super) raised_at_unix_seconds: u64,
}

/// Everything one record holds: the notices that name a removed device, in
/// strictly ascending order of the serialized key, at most one aggregate of the
/// removed devices that no notice names and at most one of the added devices.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(super) struct Notices {
    pub(super) devices: Vec<Entry>,
    pub(super) removed: Option<Aggregate>,
    pub(super) added: Option<Aggregate>,
}

impl Notices {
    /// Whether the record would hold nothing: then it is deleted, not written.
    pub(super) const fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.removed.is_none() && self.added.is_none()
    }
}

/// The record that holds `notices`: device notices in strictly ascending key
/// order, at most `MAX_REVOKED_KEYS` of them, aggregate counts of at least 1,
/// not empty (the writer checks all of it first). The aggregates go last, the
/// removed devices before the added ones.
pub(super) fn encode(notices: &Notices) -> Vec<u8> {
    let mut out = RecordWriter::new(FORMAT);
    let aggregates = [
        (REMOVED_COUNT_SUBJECT, notices.removed),
        (ADDED_COUNT_SUBJECT, notices.added),
    ];
    let entries =
        notices.devices.len() + aggregates.iter().filter(|(_, held)| held.is_some()).count();
    // At most `MAX_ENTRIES`, which fits two bytes (asserted above).
    out.put_u16(u16::try_from(entries).unwrap_or(u16::MAX));
    for entry in &notices.devices {
        out.put_u8(DEVICE_SUBJECT);
        out.put_u8(entry.device_id.get());
        out.put(&entry.key.serialize());
        out.put_u64(entry.raised_at_unix_seconds);
    }
    for (subject, held) in aggregates {
        if let Some(aggregate) = held {
            out.put_u8(subject);
            out.put_u32(aggregate.count);
            out.put_u64(aggregate.raised_at_unix_seconds);
        }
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
    removed: Option<Aggregate>,
    added: Option<Aggregate>,
}

/// What a record holds, with no key checked, for a read that gives no key to
/// its caller.
pub(super) struct Unchecked {
    /// The keys of the notices that name a device, each with its time.
    pub(super) devices: Vec<([u8; DEVICE_AUTH_PUBLIC_KEY_BYTES], u64)>,
    pub(super) removed: Option<Aggregate>,
    pub(super) added: Option<Aggregate>,
}

impl RawNotices {
    /// The first step of a read, refusing anything [`encode`] would not have
    /// written but a key that is not canonical: another format byte; a count of
    /// zero or above `MAX_ENTRIES`; a length that is not that count with none,
    /// one or two aggregates in it (checked before an entry is read); another
    /// subject byte; an aggregate before a device notice, two of one kind, the
    /// added devices before the removed ones, or a count of zero; more than
    /// `MAX_REVOKED_KEYS` device notices; a device id out of range, a key of
    /// another type, keys that are not strictly ascending.
    pub(super) fn parse(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
        let count = usize::from(reader.u16().map_err(layout)?);
        if !(1..=MAX_ENTRIES).contains(&count) {
            return Err(malformed());
        }
        let device_count = device_count(reader.rest().len(), count)?;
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
        let (mut removed, mut added) = (None, None);
        for _ in device_count..count {
            let (subject, aggregate) = read_aggregate(&mut reader)?;
            // Each kind has one place: the removed devices, then the added ones.
            let place = match subject {
                REMOVED_COUNT_SUBJECT if added.is_none() => &mut removed,
                ADDED_COUNT_SUBJECT => &mut added,
                _ => return Err(malformed()),
            };
            if place.replace(aggregate).is_some() {
                return Err(malformed());
            }
        }
        reader.finish().map_err(layout)?;
        Ok(Self {
            devices,
            removed,
            added,
        })
    }

    /// What the record holds, with no key checked.
    pub(super) fn into_unchecked(self) -> Unchecked {
        Unchecked {
            devices: self
                .devices
                .into_iter()
                .map(|raw| (raw.key, raw.raised_at_unix_seconds))
                .collect(),
            removed: self.removed,
            added: self.added,
        }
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
            removed: self.removed,
            added: self.added,
        })
    }
}

/// How many of `count` entries (at least 1) are device notices: the `body_len`
/// bytes after the count fix how many aggregates follow them, at most
/// `MAX_AGGREGATES`, because the two entry sizes give each number another length.
fn device_count(body_len: usize, count: usize) -> Result<usize, StoreError> {
    (0..=MAX_AGGREGATES.min(count))
        .map(|aggregates| (count - aggregates, aggregates))
        .find(|(devices, aggregates)| {
            devices * DEVICE_ENTRY_LEN + aggregates * AGGREGATE_ENTRY_LEN == body_len
        })
        .map(|(devices, _)| devices)
        .ok_or(malformed())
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

/// An aggregate of exactly [`AGGREGATE_ENTRY_LEN`] bytes, with its subject byte,
/// which the caller judges.
fn read_aggregate(reader: &mut RecordReader<'_>) -> Result<(u8, Aggregate), StoreError> {
    let subject = reader.u8().map_err(layout)?;
    let count = reader.u32().map_err(layout)?;
    if count == 0 {
        return Err(malformed());
    }
    let aggregate = Aggregate {
        count,
        raised_at_unix_seconds: reader.u64().map_err(layout)?,
    };
    Ok((subject, aggregate))
}

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::ContactDeviceNoticesMalformed)
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}
