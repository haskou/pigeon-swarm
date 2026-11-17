// SPDX-License-Identifier: AGPL-3.0-only
//! The notices record of one contact and its strict decoding (layout in the
//! module documentation of `contact_device_notices`). Pure functions, no I/O.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::DEVICE_AUTH_PUBLIC_KEY_BYTES;

use crate::contacts::MAX_REVOKED_KEYS;
use crate::error::{ContactError, StoreError};

/// Format byte of the record.
const FORMAT: u8 = 0x01;
/// Bytes before the first entry: the format byte and the count.
const HEADER_LEN: usize = 1 + 2;
/// Bytes of one entry: device id, device key, raised-at time.
const ENTRY_LEN: usize = 1 + DEVICE_AUTH_PUBLIC_KEY_BYTES + 8;

// The count is stored in two bytes.
const _: () = assert!(MAX_REVOKED_KEYS <= u16::MAX as usize);

/// One pending notice of a contact: the device that was removed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Entry {
    pub(super) device_id: DeviceId,
    pub(super) key: DeviceAuthPublicKey,
    pub(super) raised_at_unix_seconds: u64,
}

/// The record that holds `entries`, which are in strictly ascending order of
/// the serialized key and number `1..=MAX_REVOKED_KEYS` (the writer checks both
/// before it calls this).
pub(super) fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(FORMAT);
    // At most `MAX_REVOKED_KEYS`, which fits two bytes (asserted above).
    let count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in entries {
        out.push(entry.device_id.get());
        out.extend_from_slice(&entry.key.serialize());
        out.extend_from_slice(&entry.raised_at_unix_seconds.to_be_bytes());
    }
    out
}

/// Reads a record back, refusing anything [`encode`] would not have written:
/// another format byte, a count of zero or above `MAX_REVOKED_KEYS`, a length
/// that is not exactly the one the count says (checked before an entry is
/// read), a device id out of range, a key that is not canonical, keys that are
/// not strictly ascending (so one set has one encoding and no key repeats).
pub(super) fn decode(record: &[u8]) -> Result<Vec<Entry>, StoreError> {
    let (header, body) = record.split_at_checked(HEADER_LEN).ok_or_else(malformed)?;
    let &[format, count_high, count_low] = header else {
        return Err(malformed());
    };
    let count = usize::from(u16::from_be_bytes([count_high, count_low]));
    let sized = count
        .checked_mul(ENTRY_LEN)
        .is_some_and(|expected| expected == body.len());
    if format != FORMAT || !(1..=MAX_REVOKED_KEYS).contains(&count) || !sized {
        return Err(malformed());
    }
    let mut entries: Vec<Entry> = Vec::new();
    for bytes in body.as_chunks::<ENTRY_LEN>().0 {
        let entry = read_entry(bytes)?;
        let ascending = entries
            .last()
            .is_none_or(|last| last.key.serialize() < entry.key.serialize());
        if !ascending {
            return Err(malformed());
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// One entry of exactly [`ENTRY_LEN`] bytes.
fn read_entry(bytes: &[u8]) -> Result<Entry, StoreError> {
    let (id, rest) = bytes.split_first().ok_or_else(malformed)?;
    let (key_bytes, time) = rest
        .split_at_checked(DEVICE_AUTH_PUBLIC_KEY_BYTES)
        .ok_or_else(malformed)?;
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

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::ContactDeviceNoticesMalformed)
}
