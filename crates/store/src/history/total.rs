// SPDX-License-Identifier: AGPL-3.0-only
//! The total of the profile: the rows and the value bytes of every conversation, kept so that an
//! append reads two records and never ranges over the rows. It is derived from the counters, so it
//! is never a reason to lose a message: a total that is missing while a counter exists, or that is
//! below the counter being written, is rebuilt from the counter range, and a delete always
//! rebuilds it. A profile with no row has no total.
//!
//! Layout: format `0x01`, the row count as `u64` big endian, then the sum of the stored value
//! lengths as `u64` big endian, 17 bytes in all. The reader refuses every other length and format
//! byte, a row count of 0 and a sum outside `rows x 27` to `rows x 261 284`. A malformed total is
//! refused by every reader and only a delete of a conversation repairs it; a malformed counter
//! fails a rebuild closed, so nothing is written over it (a counter cannot be planted from
//! outside, its tag and the keyed set sum are checked at every open).

use pigeon_core::history::charge::Usage;
use pigeon_core::record::RecordReader;

use super::counter::{decode_named, layout, malformed, value_bytes_fit};
use super::names::{COUNTER_PREFIX, TOTAL_NAME};
use crate::database::{RawRecords, range_of_prefix};
use crate::error::StoreError;

/// The only format byte of a total.
const FORMAT: u8 = 0x01;

/// The length of a total.
const LEN: usize = 1 + 8 + 8;

/// The value of `usage`, which holds at least one row.
pub(super) fn encode(usage: Usage) -> [u8; LEN] {
    let mut value = [FORMAT; LEN];
    value[1..9].copy_from_slice(&usage.rows().to_be_bytes());
    value[9..].copy_from_slice(&usage.value_bytes().to_be_bytes());
    value
}

/// The usage a stored total holds.
///
/// # Errors
/// [`crate::error::HistoryError::HistoryMalformed`] for any value the writer would not write.
pub(super) fn decode(value: &[u8]) -> Result<Usage, StoreError> {
    let mut reader = RecordReader::open_exact(value, FORMAT, LEN).map_err(layout)?;
    let rows = reader.u64().map_err(layout)?;
    let value_bytes = reader.u64().map_err(layout)?;
    if rows == 0 || !value_bytes_fit(rows, value_bytes) {
        return Err(malformed());
    }
    Ok(Usage::new(rows, value_bytes))
}

/// The usage of the whole profile as the rows say it: the sum of every counter. The width of
/// the range is the number of conversations, at most one per contact.
///
/// # Errors
/// [`crate::error::HistoryError::HistoryMalformed`] for a counter the writer would not write or
/// a sum that does not fit.
pub(super) fn rebuild(reader: &impl RawRecords) -> Result<Usage, StoreError> {
    let (first, end) = range_of_prefix(COUNTER_PREFIX);
    let mut total = Usage::default();
    for (name, value) in reader.read_name_range(&first, &end)? {
        let usage = decode_named(&name, &value)?.usage();
        total = Usage::new(
            total
                .rows()
                .checked_add(usage.rows())
                .ok_or_else(malformed)?,
            total
                .value_bytes()
                .checked_add(usage.value_bytes())
                .ok_or_else(malformed)?,
        );
    }
    Ok(total)
}

/// The usage of the whole profile, given the usage `conversation` of the account at hand: the
/// stored total when it is at or above that usage, else the rebuilt one. Writes nothing; a
/// writer stores what it returns, changed, in its transaction.
///
/// # Errors
/// [`crate::error::HistoryError::HistoryMalformed`] for a total or a counter the writer would not
/// write.
pub(super) fn read(reader: &impl RawRecords, conversation: Usage) -> Result<Usage, StoreError> {
    match reader.get(TOTAL_NAME)? {
        Some(stored) => {
            let total = decode(&stored)?;
            if total.rows() >= conversation.rows()
                && total.value_bytes() >= conversation.value_bytes()
            {
                Ok(total)
            } else {
                rebuild(reader)
            }
        }
        None => rebuild(reader),
    }
}

/// Writes the total, or removes it when `usage` holds no row: absence is the one encoding of a
/// profile with no history.
pub(super) fn write(writer: &impl RawRecords, usage: Usage) -> Result<(), StoreError> {
    if usage.rows() == 0 {
        writer.delete(TOTAL_NAME).map(drop)
    } else {
        writer.put(TOTAL_NAME, &encode(usage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(format: u8, rows: u64, value_bytes: u64) -> Vec<u8> {
        let mut value = vec![format];
        value.extend_from_slice(&rows.to_be_bytes());
        value.extend_from_slice(&value_bytes.to_be_bytes());
        value
    }

    #[test]
    fn a_total_is_17_bytes_and_reads_back_as_written() {
        let usage = Usage::new(3, 0x0001_0203);
        let written = encode(usage);
        assert_eq!(written.len(), 17);
        assert_eq!(written.to_vec(), value(0x01, 3, 0x0001_0203));
        assert_eq!(decode(&written), Ok(usage));
    }

    #[test]
    fn the_value_sum_must_lie_between_27_and_261_284_bytes_a_row() {
        assert_eq!(decode(&value(0x01, 4, 108)), Ok(Usage::new(4, 108)));
        assert_eq!(decode(&value(0x01, 4, 107)), Err(malformed()));
        assert_eq!(
            decode(&value(0x01, 4, 4 * 261_284)),
            Ok(Usage::new(4, 4 * 261_284))
        );
        assert_eq!(decode(&value(0x01, 4, 4 * 261_284 + 1)), Err(malformed()));
    }

    #[test]
    fn a_row_count_of_zero_is_refused_with_any_sum() {
        assert_eq!(decode(&value(0x01, 0, 0)), Err(malformed()));
        assert_eq!(decode(&value(0x01, 0, 27)), Err(malformed()));
    }

    #[test]
    fn a_row_count_whose_product_does_not_fit_u64_is_refused_without_overflow() {
        assert_eq!(decode(&value(0x01, u64::MAX, u64::MAX)), Err(malformed()));
        assert_eq!(decode(&value(0x01, u64::MAX / 2, 0)), Err(malformed()));
    }

    #[test]
    fn another_format_or_length_is_refused_and_a_counter_is_not_a_total() {
        let good = value(0x01, 1, 27);
        assert_eq!(decode(&good), Ok(Usage::new(1, 27)));
        assert_eq!(decode(&value(0x02, 1, 27)), Err(malformed()));
        assert_eq!(decode(&value(0x00, 1, 27)), Err(malformed()));
        assert_eq!(decode(&good[..16]), Err(malformed()));
        assert_eq!(decode(&[good.clone(), vec![0]].concat()), Err(malformed()));
        assert_eq!(decode(&[]), Err(malformed()));
    }
}
