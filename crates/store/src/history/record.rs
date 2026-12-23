// SPDX-License-Identifier: AGPL-3.0-only
//! The value of one message row, format `0x03`: the format byte, the direction
//! (`0x01` sent, `0x02` received), the local time in milliseconds as a `u64` big
//! endian, the 16 bytes of the id of the row, then the text (the text rule of
//! `pigeon_proto::payload_envelope`: 1 to `MAX_TEXT_BYTES` bytes of strict UTF-8). The layout
//! is fixed, so a value that passes the reader is the one value its message is written as. A
//! row of an older format is [`HistoryError::HistoryMalformed`], never read as another layout.
//!
//! The writer builds the value in one zeroizing buffer of its exact size, so no
//! regrowth leaves a copy of the text behind. The reader refuses what the writer
//! would not write, and the text leaves it in the buffer it was read into.

use pigeon_core::history::charge::{MAX_SEND_DEVICES, sent_row_bytes};
use pigeon_core::history::row_id::RowId;
use pigeon_core::record::{LayoutError, RecordReader};
use pigeon_proto::payload_envelope::{MAX_TEXT_BYTES, text_body_length};
use zeroize::Zeroizing;

use super::{Direction, StoredMessage};
use crate::error::{HistoryError, StoreError};

/// The only format byte this version writes and reads.
const FORMAT: u8 = 0x03;

/// The bytes before the text: format, direction, the 8 bytes of the time and the 16 bytes of the
/// id.
const HEADER_LEN: usize = 1 + 1 + 8 + ROW_ID_LEN;

/// The length of the id of a row.
const ROW_ID_LEN: usize = 16;

/// The shortest value a row has: the header and a text of one byte.
pub(super) const SMALLEST_VALUE_LEN: u64 = HEADER_LEN as u64 + 1;

/// The longest value a row has: the header and a text of `MAX_TEXT_BYTES` bytes.
pub(super) const LARGEST_VALUE_LEN: u64 = HEADER_LEN as u64 + MAX_TEXT_BYTES as u64;

/// The most one row adds to the value bytes of its scopes: a sent row of the longest text with
/// the pointer of a send to the most devices ([`sent_row_bytes`]). A received row adds its value
/// only, which is smaller.
pub(super) const LARGEST_COUNTED_LEN: u64 = sent_row_bytes(LARGEST_VALUE_LEN, MAX_SEND_DEVICES);

/// The stored value length of a message whose text is `text_len` bytes.
#[must_use]
pub const fn value_len(text_len: usize) -> u64 {
    HEADER_LEN as u64 + text_len as u64
}

impl Direction {
    /// The byte of the direction in a row.
    const fn byte(self) -> u8 {
        match self {
            Self::Sent => 0x01,
            Self::Received => 0x02,
        }
    }

    /// The direction a row byte stands for; `None` for any other byte.
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Sent),
            0x02 => Some(Self::Received),
            _ => None,
        }
    }
}

/// The error of a value or a text that is not what the store writes.
const fn malformed() -> StoreError {
    StoreError::History(HistoryError::HistoryMalformed)
}

/// The error of a value whose layout is wrong, whichever way.
fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The value of the message `id` of `direction` at `time_ms` with `text`.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] when `text` is not one valid text.
pub(super) fn encode(
    direction: Direction,
    time_ms: u64,
    id: &RowId,
    text: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    text_body_length(text).map_err(|_| malformed())?;
    let mut value = Zeroizing::new(Vec::with_capacity(HEADER_LEN + text.len()));
    value.push(FORMAT);
    value.push(direction.byte());
    value.extend_from_slice(&time_ms.to_be_bytes());
    value.extend_from_slice(id.as_bytes());
    value.extend_from_slice(text);
    Ok(value)
}

/// The id of the row a stored `value` holds when it is a sent row of this layout, whatever its
/// text: the delete of a conversation and the prune read it to find the pointer to remove, and
/// never stop on a row they cannot read.
pub(super) fn sent_id(value: &[u8]) -> Option<RowId> {
    let mut reader = RecordReader::open(value, FORMAT).ok()?;
    (Direction::from_byte(reader.u8().ok()?)? == Direction::Sent).then_some(())?;
    reader.u64().ok()?;
    Some(RowId::from_bytes(reader.array().ok()?))
}

/// The message of the stored `value`. The text stays in the buffer it was read
/// into: the header is taken off its front.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for any value the writer would not write:
/// another format (the older ones included), an unknown direction, a short header, an empty, oversize or
/// non-UTF-8 text.
pub(super) fn decode(mut value: Zeroizing<Vec<u8>>) -> Result<StoredMessage, StoreError> {
    let mut reader = RecordReader::open(&value, FORMAT).map_err(layout)?;
    let direction = Direction::from_byte(reader.u8().map_err(layout)?).ok_or_else(malformed)?;
    let time_ms = reader.u64().map_err(layout)?;
    let id = RowId::from_bytes(reader.array().map_err(layout)?);
    text_body_length(reader.rest()).map_err(|_| malformed())?;
    value.drain(..HEADER_LEN);
    Ok(StoredMessage {
        direction,
        time_ms,
        id,
        text: value,
    })
}

#[cfg(test)]
mod tests;
