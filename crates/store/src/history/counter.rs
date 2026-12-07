// SPDX-License-Identifier: AGPL-3.0-only
//! The counter of one conversation and the record layout it shares with the total of the profile
//! (`total.rs`): format `0x01`, the row count as `u64` big endian, then the sum of the stored
//! value lengths of the rows as `u64` big endian, 17 bytes in all. The row count is also the index
//! the next message takes (rows are `0..count`). A conversation with no row has no counter, so a
//! stored record with 0 rows is not a value the writer writes.
//!
//! The reader refuses every other length and format byte, a row count of 0 and a value sum
//! outside `rows x 11` to `rows x 258 001` (one message is 11 to 258 001 bytes), so one tally has
//! one encoding and a tally no sequence of appends can make is never believed.

use pigeon_core::history::charge::Usage;
use pigeon_core::record::{LayoutError, RecordReader};
use pigeon_crypto::account::ACCOUNT_ID_LEN;

use super::names;
use super::record::{LARGEST_VALUE_LEN, SMALLEST_VALUE_LEN};
use crate::database::RawRecords;
use crate::error::{HistoryError, StoreError};

/// The only format byte this version writes and reads.
const FORMAT: u8 = 0x01;

/// The length of a counter or a total.
const LEN: usize = 1 + 8 + 8;

/// The error of a value that is not what the writer writes.
pub(super) const fn malformed() -> StoreError {
    StoreError::History(HistoryError::HistoryMalformed)
}

/// The error of a value whose layout is wrong, whichever way.
fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The value of `usage`, which holds at least one row.
pub(super) fn encode(usage: Usage) -> [u8; LEN] {
    let mut value = [FORMAT; LEN];
    value[1..9].copy_from_slice(&usage.rows().to_be_bytes());
    value[9..].copy_from_slice(&usage.value_bytes().to_be_bytes());
    value
}

/// The usage a stored counter or total holds.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for any value the writer would not write.
pub(super) fn decode(value: &[u8]) -> Result<Usage, StoreError> {
    let mut reader = RecordReader::open_exact(value, FORMAT, LEN).map_err(layout)?;
    let rows = reader.u64().map_err(layout)?;
    let value_bytes = reader.u64().map_err(layout)?;
    let smallest = u128::from(rows) * u128::from(SMALLEST_VALUE_LEN);
    let largest = u128::from(rows) * u128::from(LARGEST_VALUE_LEN);
    if rows == 0 || !(smallest..=largest).contains(&u128::from(value_bytes)) {
        return Err(malformed());
    }
    Ok(Usage::new(rows, value_bytes))
}

/// The usage of the conversation with `account`: its counter, or an empty usage when there is no
/// counter.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for a counter the writer would not write.
pub(super) fn read(
    reader: &impl RawRecords,
    account: &[u8; ACCOUNT_ID_LEN],
) -> Result<Usage, StoreError> {
    reader
        .get(&names::counter_name(account))?
        .map_or(Ok(Usage::default()), |stored| decode(&stored))
}

/// Writes the counter of `account`, which holds at least one row.
pub(super) fn write(
    writer: &impl RawRecords,
    account: &[u8; ACCOUNT_ID_LEN],
    usage: Usage,
) -> Result<(), StoreError> {
    writer.put(&names::counter_name(account), &encode(usage))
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
    fn a_tally_is_17_bytes_and_reads_back_as_written() {
        let usage = Usage::new(3, 0x0001_0203);
        let written = encode(usage);
        assert_eq!(written.len(), 17);
        assert_eq!(written.to_vec(), value(0x01, 3, 0x0001_0203));
        assert_eq!(decode(&written), Ok(usage));
    }

    #[test]
    fn the_value_sum_must_lie_between_eleven_and_258_001_bytes_a_row() {
        assert_eq!(decode(&value(0x01, 4, 44)), Ok(Usage::new(4, 44)));
        assert_eq!(decode(&value(0x01, 4, 43)), Err(malformed()));
        assert_eq!(
            decode(&value(0x01, 4, 4 * 258_001)),
            Ok(Usage::new(4, 4 * 258_001))
        );
        assert_eq!(decode(&value(0x01, 4, 4 * 258_001 + 1)), Err(malformed()));
    }

    #[test]
    fn a_row_count_of_zero_is_refused_with_any_sum() {
        assert_eq!(decode(&value(0x01, 0, 0)), Err(malformed()));
        assert_eq!(decode(&value(0x01, 0, 11)), Err(malformed()));
    }

    #[test]
    fn a_row_count_whose_product_does_not_fit_u64_is_refused_without_overflow() {
        assert_eq!(decode(&value(0x01, u64::MAX, u64::MAX)), Err(malformed()));
        assert_eq!(decode(&value(0x01, u64::MAX / 2, 0)), Err(malformed()));
    }

    #[test]
    fn another_format_or_length_is_refused() {
        let good = value(0x01, 1, 11);
        assert_eq!(decode(&good), Ok(Usage::new(1, 11)));
        assert_eq!(decode(&value(0x02, 1, 11)), Err(malformed()));
        assert_eq!(decode(&value(0x00, 1, 11)), Err(malformed()));
        assert_eq!(decode(&good[..16]), Err(malformed()));
        assert_eq!(decode(&[good.clone(), vec![0]].concat()), Err(malformed()));
        assert_eq!(decode(&[]), Err(malformed()));
    }
}
