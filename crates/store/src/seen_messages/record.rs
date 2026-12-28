// SPDX-License-Identifier: AGPL-3.0-only
//! The values of the records of the set of seen message ids. Each layout is exact, so a value that
//! passes its reader is the one value its record is written as:
//!
//! - shown entry, 17 bytes, format `0x02`: format, first-seen as unix seconds (`u64` big endian),
//!   sender time as unix milliseconds (`u64` big endian);
//! - owed entry, 52 to 306 bytes, format `0x03`: format, first-seen, sender time, the 32-byte hash
//!   of the device key of the sender device the copy came from, that device id (`1..=127`) and,
//!   behind a one-byte length (1 to 255), the id of the network whose mailbox the copy came in;
//! - count of one account, 3 bytes, format `0x01`: format, the count as `u16` big endian,
//!   `1..=PER_SENDER_CAP` (no entry is no record);
//! - count of the set, 5 bytes, format `0x01`: format, the count as `u32` big endian,
//!   `1..=TOTAL_CAP`;
//! - watermark of one account and floor of the set, 9 bytes each, format `0x01`: format, the mark
//!   as unix milliseconds (`u64` big endian), never 0 (no mark is no record);
//! - count of the watermarks, 5 bytes, format `0x01`: format, the count as `u32` big endian,
//!   `1..=WATERMARK_CAP`.
//!
//! The reader refuses every other length, format byte and count (an entry of an older format is no
//! entry: nothing reads it); the writer refuses to write a value the reader would refuse.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_core::seen_messages::{PER_SENDER_CAP, TOTAL_CAP, watermark::WATERMARK_CAP};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN;
use pigeon_proto::identity_records::MAX_NETWORK_ID_BYTES;

use super::OwedAck;
use crate::error::{SeenMessageError, StoreError};

/// The format byte of a shown entry.
const SHOWN_FORMAT: u8 = 0x02;

/// The format byte of an owed entry.
const OWED_FORMAT: u8 = 0x03;

/// The format byte of the counts, the watermarks and the floor.
const FORMAT: u8 = 0x01;

/// The length of a shown entry.
pub(super) const SHOWN_LEN: usize = 1 + 8 + 8;

/// The length of the count of one account.
pub(super) const COUNT_LEN: usize = 1 + 2;

/// The length of the count of the set.
pub(super) const TOTAL_LEN: usize = 1 + 4;

/// The length of a watermark or of the floor.
pub(super) const MARK_LEN: usize = 1 + 8;

/// The length of the count of the watermarks.
pub(super) const MARK_COUNT_LEN: usize = 1 + 4;

/// The two times an entry remembers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Times {
    /// The unix seconds the entry was first seen at.
    pub(super) first_seen: u64,
    /// The sender time of the copy, in unix milliseconds.
    pub(super) sender_time_ms: u64,
}

/// The error of a value that is not what this module writes.
pub(super) const fn malformed() -> StoreError {
    StoreError::SeenMessage(SeenMessageError::SeenMessageMalformed)
}

/// The error of a value whose layout is wrong, whichever way.
fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The value of a shown entry with the times `times`.
pub(super) fn encode_shown(times: Times) -> [u8; SHOWN_LEN] {
    let mut value = [SHOWN_FORMAT; SHOWN_LEN];
    value[1..9].copy_from_slice(&times.first_seen.to_be_bytes());
    value[9..].copy_from_slice(&times.sender_time_ms.to_be_bytes());
    value
}

/// The times of the shown entry `value`.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write.
pub(super) fn decode_shown(value: &[u8]) -> Result<Times, StoreError> {
    let mut reader = RecordReader::open_exact(value, SHOWN_FORMAT, SHOWN_LEN).map_err(layout)?;
    times(&mut reader)
}

/// The value of the owed entry `owed`.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for a network id that is empty or above
/// [`MAX_NETWORK_ID_BYTES`].
pub(super) fn encode_owed(owed: &OwedAck) -> Result<Vec<u8>, StoreError> {
    let mut value = RecordWriter::new(OWED_FORMAT);
    value.put_u64(owed.first_seen());
    value.put_u64(owed.sender_time_ms());
    value.put(owed.device_key_hash());
    value.put_u8(owed.device_id().get());
    value
        .put_prefixed_u8(network_id(owed.network())?)
        .map_err(layout)?;
    Ok(value.finish())
}

/// The owed entry `value` stands for.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write, a device
/// id outside `1..=127` and an empty network id included.
pub(super) fn decode_owed(value: &[u8]) -> Result<OwedAck, StoreError> {
    let mut reader = RecordReader::open(value, OWED_FORMAT).map_err(layout)?;
    let times = times(&mut reader)?;
    let device_key_hash = reader.array::<DEVICE_ADDRESS_HASH_LEN>().map_err(layout)?;
    let device_id = DeviceId::new(reader.u8().map_err(layout)?).map_err(|_| malformed())?;
    let network = network_id(reader.prefixed_u8().map_err(layout)?)?.to_vec();
    reader.finish().map_err(layout)?;
    Ok(OwedAck::new(
        times.first_seen,
        times.sender_time_ms,
        device_key_hash,
        device_id,
        network,
    ))
}

/// `bytes` when their length is one a network id has.
fn network_id(bytes: &[u8]) -> Result<&[u8], StoreError> {
    (1..=MAX_NETWORK_ID_BYTES)
        .contains(&bytes.len())
        .then_some(bytes)
        .ok_or_else(malformed)
}

/// The two times at the start of an entry.
fn times(reader: &mut RecordReader<'_>) -> Result<Times, StoreError> {
    Ok(Times {
        first_seen: reader.u64().map_err(layout)?,
        sender_time_ms: reader.u64().map_err(layout)?,
    })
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
    encode_wide_count(count, TOTAL_CAP)
}

/// The count of the set.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write.
pub(super) fn decode_total(value: &[u8]) -> Result<usize, StoreError> {
    decode_wide_count(value, TOTAL_CAP)
}

/// The value of the count of the watermarks.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for a count of 0 or above [`WATERMARK_CAP`].
pub(super) fn encode_mark_count(count: usize) -> Result<[u8; MARK_COUNT_LEN], StoreError> {
    encode_wide_count(count, WATERMARK_CAP)
}

/// The count of the watermarks.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write.
pub(super) fn decode_mark_count(value: &[u8]) -> Result<usize, StoreError> {
    decode_wide_count(value, WATERMARK_CAP)
}

/// A count of `1..=cap` as `u32`.
fn encode_wide_count(count: usize, cap: usize) -> Result<[u8; TOTAL_LEN], StoreError> {
    if !(1..=cap).contains(&count) {
        return Err(malformed());
    }
    let count = u32::try_from(count).map_err(|_| malformed())?;
    let mut value = [FORMAT; TOTAL_LEN];
    value[1..].copy_from_slice(&count.to_be_bytes());
    Ok(value)
}

/// A count of `1..=cap` read from its `u32` record.
fn decode_wide_count(value: &[u8], cap: usize) -> Result<usize, StoreError> {
    let count = RecordReader::open_exact(value, FORMAT, TOTAL_LEN)
        .and_then(|mut reader| reader.u32())
        .map_err(layout)?;
    let count = usize::try_from(count).map_err(|_| malformed())?;
    if (1..=cap).contains(&count) {
        Ok(count)
    } else {
        Err(malformed())
    }
}

/// The value of a watermark or of the floor: `time_ms`, unix milliseconds.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for 0: no mark is no record.
pub(super) fn encode_mark(time_ms: u64) -> Result<[u8; MARK_LEN], StoreError> {
    if time_ms == 0 {
        return Err(malformed());
    }
    let mut value = [FORMAT; MARK_LEN];
    value[1..].copy_from_slice(&time_ms.to_be_bytes());
    Ok(value)
}

/// The time of a watermark or of the floor.
///
/// # Errors
/// [`SeenMessageError::SeenMessageMalformed`] for any value the writer would not write.
pub(super) fn decode_mark(value: &[u8]) -> Result<u64, StoreError> {
    let time_ms = RecordReader::open_exact(value, FORMAT, MARK_LEN)
        .and_then(|mut reader| reader.u64())
        .map_err(layout)?;
    if time_ms == 0 {
        Err(malformed())
    } else {
        Ok(time_ms)
    }
}

#[cfg(test)]
mod tests;
