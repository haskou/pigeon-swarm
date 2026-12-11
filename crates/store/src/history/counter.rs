// SPDX-License-Identifier: AGPL-3.0-only
//! The counter of one conversation: format `0x02`, the lowest live index `low`, the index `next`
//! the next message takes and the sum of the stored value lengths of the rows, each a `u64` big
//! endian, 25 bytes in all. The rows are `low..next`, so a prune moves only `low` and an index is
//! never used twice. A conversation with no row has no counter, so a stored record with 0 rows
//! (`low >= next`) is not a value the writer writes.
//!
//! The reader refuses every other length and format byte (the total's layout `0x01` is not a
//! counter), `low >= next` and a value sum outside `rows x 11` to `rows x 258 001` (one message is
//! 11 to 258 001 bytes), so one tally has one encoding and a tally no sequence of appends and
//! prunes can make is never believed. The total of the profile has its own layout (`total.rs`).

use pigeon_core::history::charge::Usage;
use pigeon_core::record::{LayoutError, RecordReader};
use pigeon_crypto::account::ACCOUNT_ID_LEN;

use super::names;
use super::record::{LARGEST_VALUE_LEN, SMALLEST_VALUE_LEN};
use crate::database::RawRecords;
use crate::error::{HistoryError, StoreError};

/// The only format byte of a counter.
const FORMAT: u8 = 0x02;

/// The length of a counter.
const LEN: usize = 1 + 8 + 8 + 8;

/// The error of a value that is not what the writer writes.
pub(super) const fn malformed() -> StoreError {
    StoreError::History(HistoryError::HistoryMalformed)
}

/// The error of a value whose layout is wrong, whichever way.
pub(super) fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// Whether `value_bytes` can be the stored lengths of `rows` rows: 11 to 258 001 bytes each. The
/// one test of every reader of a tally, counter and total alike.
pub(super) fn value_bytes_fit(rows: u64, value_bytes: u64) -> bool {
    let smallest = u128::from(rows) * u128::from(SMALLEST_VALUE_LEN);
    let largest = u128::from(rows) * u128::from(LARGEST_VALUE_LEN);
    (smallest..=largest).contains(&u128::from(value_bytes))
}

/// What one conversation holds: the live indexes `low..next` and the stored value bytes of their
/// rows. Built only by [`Counter::checked`], so the invariants of the layout hold for every value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counter {
    low: u64,
    next: u64,
    value_bytes: u64,
}

impl Counter {
    /// The counter of a conversation with no row: the one value that has `low == next`, never
    /// stored.
    pub(super) const EMPTY: Self = Self {
        low: 0,
        next: 0,
        value_bytes: 0,
    };

    /// The counter of the rows `low..next` whose stored values add up to `value_bytes`.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] for `low >= next` or a sum no rows can have.
    pub(super) fn checked(low: u64, next: u64, value_bytes: u64) -> Result<Self, StoreError> {
        if low >= next || !value_bytes_fit(next - low, value_bytes) {
            return Err(malformed());
        }
        Ok(Self {
            low,
            next,
            value_bytes,
        })
    }

    /// The lowest live index.
    pub(super) const fn low(&self) -> u64 {
        self.low
    }

    /// The index the next message takes.
    pub(super) const fn next(&self) -> u64 {
        self.next
    }

    /// The rows and the value bytes the bounds count.
    pub(super) const fn usage(&self) -> Usage {
        Usage::new(self.next - self.low, self.value_bytes)
    }

    /// The counter after one more row of `value_len` bytes at `next`; `None` when an index or a
    /// sum would pass `u64::MAX`.
    pub(super) fn with_row(&self, value_len: u64) -> Option<Self> {
        Some(Self {
            low: self.low,
            next: self.next.checked_add(1)?,
            value_bytes: self.value_bytes.checked_add(value_len)?,
        })
    }

    /// The counter once the rows below `new_low`, whose stored values add up to `removed_bytes`,
    /// are gone: only `low` and the sum move.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] when the result is not a counter the writer writes.
    pub(super) fn without_rows_below(
        &self,
        new_low: u64,
        removed_bytes: u64,
    ) -> Result<Self, StoreError> {
        let value_bytes = self
            .value_bytes
            .checked_sub(removed_bytes)
            .ok_or_else(malformed)?;
        Self::checked(new_low, self.next, value_bytes)
    }

    /// The value of the counter.
    pub(super) fn encode(&self) -> [u8; LEN] {
        let mut value = [FORMAT; LEN];
        value[1..9].copy_from_slice(&self.low.to_be_bytes());
        value[9..17].copy_from_slice(&self.next.to_be_bytes());
        value[17..].copy_from_slice(&self.value_bytes.to_be_bytes());
        value
    }

    /// The counter a stored value holds.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] for any value the writer would not write.
    pub(super) fn decode(value: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open_exact(value, FORMAT, LEN).map_err(layout)?;
        let low = reader.u64().map_err(layout)?;
        let next = reader.u64().map_err(layout)?;
        let value_bytes = reader.u64().map_err(layout)?;
        Self::checked(low, next, value_bytes)
    }
}

/// The counter of the conversation with `account`, or [`Counter::EMPTY`] when there is none.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for a counter the writer would not write.
pub(super) fn read(
    reader: &impl RawRecords,
    account: &[u8; ACCOUNT_ID_LEN],
) -> Result<Counter, StoreError> {
    reader
        .get(&names::counter_name(account))?
        .map_or(Ok(Counter::EMPTY), |stored| Counter::decode(&stored))
}

/// Writes the counter of `account`, which holds at least one row.
pub(super) fn write(
    writer: &impl RawRecords,
    account: &[u8; ACCOUNT_ID_LEN],
    counter: &Counter,
) -> Result<(), StoreError> {
    writer.put(&names::counter_name(account), &counter.encode())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(format: u8, low: u64, next: u64, value_bytes: u64) -> Vec<u8> {
        let mut value = vec![format];
        value.extend_from_slice(&low.to_be_bytes());
        value.extend_from_slice(&next.to_be_bytes());
        value.extend_from_slice(&value_bytes.to_be_bytes());
        value
    }

    fn counter(low: u64, next: u64, value_bytes: u64) -> Counter {
        Counter::checked(low, next, value_bytes).unwrap()
    }

    #[test]
    fn a_counter_is_25_bytes_and_reads_back_as_written() {
        let held = counter(2, 5, 0x0001_0203);
        let written = held.encode();
        assert_eq!(written.len(), 25);
        assert_eq!(written.to_vec(), value(0x02, 2, 5, 0x0001_0203));
        assert_eq!(Counter::decode(&written), Ok(held));
        assert_eq!(held.usage(), Usage::new(3, 0x0001_0203));
        assert_eq!((held.low(), held.next()), (2, 5));
    }

    #[test]
    fn the_value_sum_must_lie_between_eleven_and_258_001_bytes_a_row() {
        assert_eq!(
            Counter::decode(&value(0x02, 0, 4, 44)),
            Ok(counter(0, 4, 44))
        );
        assert_eq!(Counter::decode(&value(0x02, 0, 4, 43)), Err(malformed()));
        assert_eq!(
            Counter::decode(&value(0x02, 0, 4, 4 * 258_001)),
            Ok(counter(0, 4, 4 * 258_001))
        );
        assert_eq!(
            Counter::decode(&value(0x02, 0, 4, 4 * 258_001 + 1)),
            Err(malformed())
        );
        assert_eq!(
            Counter::decode(&value(0x02, 6, 10, 44)),
            Ok(counter(6, 10, 44)),
            "the rows are next - low, not next"
        );
        assert_eq!(
            Counter::decode(&value(0x02, 6, 10, 4 * 258_001 + 1)),
            Err(malformed())
        );
    }

    #[test]
    fn a_counter_with_no_row_is_refused_with_any_sum() {
        for (low, next) in [(0, 0), (5, 5), (6, 5), (u64::MAX, 0)] {
            assert_eq!(
                Counter::decode(&value(0x02, low, next, 11)),
                Err(malformed())
            );
            assert_eq!(
                Counter::decode(&value(0x02, low, next, 0)),
                Err(malformed())
            );
        }
    }

    #[test]
    fn a_row_count_whose_product_does_not_fit_u64_is_refused_without_overflow() {
        assert_eq!(
            Counter::decode(&value(0x02, 0, u64::MAX, u64::MAX)),
            Err(malformed())
        );
        assert_eq!(
            Counter::decode(&value(0x02, 0, u64::MAX / 2, 0)),
            Err(malformed())
        );
    }

    #[test]
    fn another_format_or_length_is_refused_and_the_format_01_form_is_not_read() {
        let good = value(0x02, 0, 1, 11);
        assert_eq!(Counter::decode(&good), Ok(counter(0, 1, 11)));
        assert_eq!(Counter::decode(&value(0x01, 0, 1, 11)), Err(malformed()));
        assert_eq!(Counter::decode(&value(0x03, 0, 1, 11)), Err(malformed()));
        assert_eq!(Counter::decode(&value(0x00, 0, 1, 11)), Err(malformed()));
        assert_eq!(Counter::decode(&good[..24]), Err(malformed()));
        assert_eq!(
            Counter::decode(&[good.clone(), vec![0]].concat()),
            Err(malformed())
        );
        let old_form: Vec<u8> = [
            vec![0x01],
            1_u64.to_be_bytes().to_vec(),
            11_u64.to_be_bytes().to_vec(),
        ]
        .concat();
        assert_eq!(old_form.len(), 17);
        assert_eq!(Counter::decode(&old_form), Err(malformed()));
        assert_eq!(Counter::decode(&[]), Err(malformed()));
    }

    #[test]
    fn a_row_moves_next_and_the_sum_and_stops_at_the_end_of_u64() {
        assert_eq!(Counter::EMPTY.with_row(15), Some(counter(0, 1, 15)));
        assert_eq!(counter(3, 7, 60).with_row(15), Some(counter(3, 8, 75)));
        assert_eq!(counter(u64::MAX - 5, u64::MAX, 55).with_row(11), None);
        assert_eq!(counter(0, 2, 22).with_row(u64::MAX), None);
    }

    #[test]
    fn a_prune_moves_low_and_the_sum_only() {
        let before = counter(0, 10, 150);
        assert_eq!(before.without_rows_below(4, 60), Ok(counter(4, 10, 90)));
        assert_eq!(
            before.without_rows_below(4, 151),
            Err(malformed()),
            "more bytes than the counter holds"
        );
        assert_eq!(
            before.without_rows_below(10, 150),
            Err(malformed()),
            "a prune never empties a conversation"
        );
        assert_eq!(
            before.without_rows_below(4, 0),
            Ok(counter(4, 10, 150)),
            "6 rows of 25 bytes are within 11 to 258 001"
        );
        assert_eq!(
            before.without_rows_below(9, 149),
            Err(malformed()),
            "one row of 1 byte is below 11"
        );
    }
}
