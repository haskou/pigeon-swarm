// SPDX-License-Identifier: AGPL-3.0-only
//! The values of the four records of the set of seen message ids, all in format `0x01`. Each has
//! one fixed length, so a value that passes its reader is the one value its record is written as:
//!
//! - shown entry, 9 bytes: format, first-seen as unix seconds (`u64` big endian);
//! - owed entry, 42 bytes: format, first-seen, the 32-byte hash of the device key of the sender
//!   device the copy came from and that device id (`1..=127`);
//! - count of one account, 3 bytes: format, the count as `u16` big endian, `1..=PER_SENDER_CAP`
//!   (no entry is no record);
//! - count of the set, 5 bytes: format, the count as `u32` big endian, `1..=TOTAL_CAP`.
//!
//! The reader refuses every other length, format byte and count; the writer refuses to write a
//! count the reader would refuse.

use pigeon_core::record::{LayoutError, RecordReader};
use pigeon_core::seen_messages::{PER_SENDER_CAP, TOTAL_CAP};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN;

use super::OwedAck;
use crate::error::{SeenMessageError, StoreError};

/// The only format byte this version writes and reads, in all four records.
const FORMAT: u8 = 0x01;

/// The length of a shown entry.
pub(super) const SHOWN_LEN: usize = 1 + 8;

/// The length of an owed entry.
pub(super) const OWED_LEN: usize = 1 + 8 + DEVICE_ADDRESS_HASH_LEN + 1;

/// The length of the count of one account.
pub(super) const COUNT_LEN: usize = 1 + 2;

/// The length of the count of the set.
pub(super) const TOTAL_LEN: usize = 1 + 4;

/// The error of a value that is not what this module writes.
pub(super) const fn malformed() -> StoreError {
    StoreError::SeenMessage(SeenMessageError::SeenMessageMalformed)
}

/// The error of a value whose layout is wrong, whichever way.
fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The value of a shown entry first seen at `first_seen`.
pub(super) fn encode_shown(first_seen: u64) -> [u8; SHOWN_LEN] {
    let mut value = [FORMAT; SHOWN_LEN];
    value[1..].copy_from_slice(&first_seen.to_be_bytes());
    value
}

/// The first-seen time of the shown entry `value`.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write.
pub(super) fn decode_shown(value: &[u8]) -> Result<u64, StoreError> {
    RecordReader::open_exact(value, FORMAT, SHOWN_LEN)
        .and_then(|mut reader| reader.u64())
        .map_err(layout)
}

/// The value of the owed entry `owed`.
pub(super) fn encode_owed(owed: &OwedAck) -> [u8; OWED_LEN] {
    let mut value = [FORMAT; OWED_LEN];
    value[1..9].copy_from_slice(&owed.first_seen().to_be_bytes());
    value[9..9 + DEVICE_ADDRESS_HASH_LEN].copy_from_slice(owed.device_key_hash());
    value[OWED_LEN - 1] = owed.device_id().get();
    value
}

/// The owed entry `value` stands for.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write, a device
/// id outside `1..=127` included.
pub(super) fn decode_owed(value: &[u8]) -> Result<OwedAck, StoreError> {
    let mut reader = RecordReader::open_exact(value, FORMAT, OWED_LEN).map_err(layout)?;
    let first_seen = reader.u64().map_err(layout)?;
    let device_key_hash = reader.array::<DEVICE_ADDRESS_HASH_LEN>().map_err(layout)?;
    let device_id = DeviceId::new(reader.u8().map_err(layout)?).map_err(|_| malformed())?;
    Ok(OwedAck::new(first_seen, device_key_hash, device_id))
}

/// The value of the count of one account.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for a count of 0 or above [`PER_SENDER_CAP`].
pub(super) fn encode_count(count: usize) -> Result<[u8; COUNT_LEN], StoreError> {
    if !(1..=PER_SENDER_CAP).contains(&count) {
        return Err(malformed());
    }
    let count = u16::try_from(count).map_err(|_| malformed())?;
    let mut value = [FORMAT; COUNT_LEN];
    value[1..].copy_from_slice(&count.to_be_bytes());
    Ok(value)
}

/// The count of one account.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write.
pub(super) fn decode_count(value: &[u8]) -> Result<usize, StoreError> {
    let count = RecordReader::open_exact(value, FORMAT, COUNT_LEN)
        .and_then(|mut reader| reader.u16())
        .map_err(layout)?;
    let count = usize::from(count);
    if (1..=PER_SENDER_CAP).contains(&count) {
        Ok(count)
    } else {
        Err(malformed())
    }
}

/// The value of the count of the set.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for a count of 0 or above [`TOTAL_CAP`].
pub(super) fn encode_total(count: usize) -> Result<[u8; TOTAL_LEN], StoreError> {
    if !(1..=TOTAL_CAP).contains(&count) {
        return Err(malformed());
    }
    let count = u32::try_from(count).map_err(|_| malformed())?;
    let mut value = [FORMAT; TOTAL_LEN];
    value[1..].copy_from_slice(&count.to_be_bytes());
    Ok(value)
}

/// The count of the set.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write.
pub(super) fn decode_total(value: &[u8]) -> Result<usize, StoreError> {
    let count = RecordReader::open_exact(value, FORMAT, TOTAL_LEN)
        .and_then(|mut reader| reader.u32())
        .map_err(layout)?;
    let count = usize::try_from(count).map_err(|_| malformed())?;
    if (1..=TOTAL_CAP).contains(&count) {
        Ok(count)
    } else {
        Err(malformed())
    }
}

#[cfg(test)]
mod tests;
