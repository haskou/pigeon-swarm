// SPDX-License-Identifier: AGPL-3.0-only
//! The counter of one conversation: format `0x02`, the lowest live index `low`, the index `next`
//! the next message takes, the sum of the stored value lengths of the rows and the local time of
//! row `next - 1`, each a `u64` big endian, then the 32 bytes of the account, 65 bytes in all. The
//! rows are `low..next`, so a prune moves only `low` and an index is never used twice; the time is
//! set by every append and no prune moves it. A conversation with no row has no counter, so a
//! stored record with 0 rows (`low >= next`) is not a value the writer writes.
//!
//! The reader refuses every other length and format byte (the total's layout `0x01` is not a
//! counter), `low >= next` and a value sum outside `rows x 27` to `rows x 261 243` (one row adds
//! 27 to 261 243 bytes: its value and, for a sent row, its pointer), so one tally has one encoding
//! and a tally no sequence of appends and prunes can make is never believed. The name of a counter
//! is computed from the account it holds and compared with the name it was read under, never
//! parsed ([`decode_named`]), so a counter under another name is not the counter of that account.
//! The total of the profile has its own layout (`total.rs`).

use pigeon_core::history::charge::Usage;
use pigeon_core::record::{LayoutError, RecordReader};
use pigeon_crypto::account::ACCOUNT_ID_LEN;

use super::names;
use super::record::{LARGEST_COUNTED_LEN, SMALLEST_VALUE_LEN};
use crate::database::RawRecords;
use crate::error::{HistoryError, StoreError};

/// The only format byte of a counter.
const FORMAT: u8 = 0x02;

/// The length of a counter.
const LEN: usize = 1 + 8 + 8 + 8 + 8 + ACCOUNT_ID_LEN;

/// The error of a value that is not what the writer writes.
pub(super) const fn malformed() -> StoreError {
    StoreError::History(HistoryError::HistoryMalformed)
}

/// The error of a value whose layout is wrong, whichever way.
pub(super) fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// Whether `value_bytes` can be what `rows` rows add: 27 to 261 243 bytes each (a received row of
/// one byte, and a sent row of the longest text with the pointer of a send to 127 devices). The
/// one test of every reader of a tally, counter and total alike.
pub(super) fn value_bytes_fit(rows: u64, value_bytes: u64) -> bool {
    let smallest = u128::from(rows) * u128::from(SMALLEST_VALUE_LEN);
    let largest = u128::from(rows) * u128::from(LARGEST_COUNTED_LEN);
    (smallest..=largest).contains(&u128::from(value_bytes))
}

/// What one conversation holds: the live indexes `low..next`, the stored value bytes of their
/// rows, the local time of the newest row and the account it belongs to. Built only by
/// [`Counter::checked`] and [`Counter::empty`], so the invariants of the layout hold for every
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counter {
    low: u64,
    next: u64,
    value_bytes: u64,
    last_ms: u64,
    account: [u8; ACCOUNT_ID_LEN],
}

impl Counter {
    /// The counter of the conversation with `account` when it has no row: the one value that has
    /// `low == next`, never stored.
    pub(super) const fn empty(account: [u8; ACCOUNT_ID_LEN]) -> Self {
        Self {
            low: 0,
            next: 0,
            value_bytes: 0,
            last_ms: 0,
            account,
        }
    }

    /// The counter of the rows `low..next` of `account` whose stored values add up to
    /// `value_bytes` and whose newest row was written at `last_ms`.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] for `low >= next` or a sum no rows can have.
    pub(super) fn checked(
        low: u64,
        next: u64,
        value_bytes: u64,
        last_ms: u64,
        account: [u8; ACCOUNT_ID_LEN],
    ) -> Result<Self, StoreError> {
        if low >= next || !value_bytes_fit(next - low, value_bytes) {
            return Err(malformed());
        }
        Ok(Self {
            low,
            next,
            value_bytes,
            last_ms,
            account,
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

    /// The local time of row `next - 1` in milliseconds, 0 for a conversation with no row.
    pub(super) const fn last_ms(&self) -> u64 {
        self.last_ms
    }

    /// The account the conversation belongs to.
    pub(super) const fn account(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account
    }

    /// The rows and the value bytes the bounds count.
    pub(super) const fn usage(&self) -> Usage {
        Usage::new(self.next - self.low, self.value_bytes)
    }

    /// The counter after one more row of `value_len` bytes at `next`, written at `time_ms`; `None`
    /// when an index or a sum would pass `u64::MAX`.
    pub(super) fn with_row(&self, value_len: u64, time_ms: u64) -> Option<Self> {
        Some(Self {
            low: self.low,
            next: self.next.checked_add(1)?,
            value_bytes: self.value_bytes.checked_add(value_len)?,
            last_ms: time_ms,
            account: self.account,
        })
    }

    /// The counter once the rows below `new_low`, whose stored values add up to `removed_bytes`,
    /// are gone: only `low` and the sum move, the time of the newest row and the account stay.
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
        Self::checked(new_low, self.next, value_bytes, self.last_ms, self.account)
    }

    /// The value of the counter.
    pub(super) fn encode(&self) -> [u8; LEN] {
        let mut value = [FORMAT; LEN];
        value[1..9].copy_from_slice(&self.low.to_be_bytes());
        value[9..17].copy_from_slice(&self.next.to_be_bytes());
        value[17..25].copy_from_slice(&self.value_bytes.to_be_bytes());
        value[25..33].copy_from_slice(&self.last_ms.to_be_bytes());
        value[33..].copy_from_slice(&self.account);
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
        let last_ms = reader.u64().map_err(layout)?;
        let account = reader.array::<ACCOUNT_ID_LEN>().map_err(layout)?;
        Self::checked(low, next, value_bytes, last_ms, account)
    }
}

/// The counter a stored `value` holds, read under `name`: the name computed from the account the
/// value holds must be `name`, so a counter planted or copied under another name is no counter of
/// the account it names.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for any value the writer would not write and for a value
/// that belongs to another name.
pub(super) fn decode_named(name: &str, value: &[u8]) -> Result<Counter, StoreError> {
    let counter = Counter::decode(value)?;
    if names::counter_name(counter.account()) != name {
        return Err(malformed());
    }
    Ok(counter)
}

/// The counter of the conversation with `account`, or [`Counter::empty`] when there is none.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for a counter the writer would not write, or one that holds
/// another account.
pub(super) fn read(
    reader: &impl RawRecords,
    account: &[u8; ACCOUNT_ID_LEN],
) -> Result<Counter, StoreError> {
    let name = names::counter_name(account);
    reader.get(&name)?.map_or_else(
        || Ok(Counter::empty(*account)),
        |stored| decode_named(&name, &stored),
    )
}

/// Writes `counter` under the name of the account it holds; it holds at least one row.
pub(super) fn write(writer: &impl RawRecords, counter: &Counter) -> Result<(), StoreError> {
    writer.put(&names::counter_name(counter.account()), &counter.encode())
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::mothers;

    use super::*;

    fn account() -> [u8; ACCOUNT_ID_LEN] {
        *mothers::account_keys_a().unwrap().account_id().as_bytes()
    }

    fn other_account() -> [u8; ACCOUNT_ID_LEN] {
        *mothers::account_keys_b().unwrap().account_id().as_bytes()
    }

    /// A stored value: `format`, the three tallies, the time and the account, as the layout says.
    fn value(
        format: u8,
        (low, next, value_bytes): (u64, u64, u64),
        last_ms: u64,
        account: [u8; ACCOUNT_ID_LEN],
    ) -> Vec<u8> {
        let mut value = vec![format];
        value.extend_from_slice(&low.to_be_bytes());
        value.extend_from_slice(&next.to_be_bytes());
        value.extend_from_slice(&value_bytes.to_be_bytes());
        value.extend_from_slice(&last_ms.to_be_bytes());
        value.extend_from_slice(&account);
        value
    }

    fn counter(low: u64, next: u64, value_bytes: u64) -> Counter {
        Counter::checked(low, next, value_bytes, 77, account()).unwrap()
    }

    fn stored(format: u8, low: u64, next: u64, value_bytes: u64) -> Vec<u8> {
        value(format, (low, next, value_bytes), 77, account())
    }

    #[test]
    fn a_counter_is_65_bytes_and_reads_back_as_written() {
        let held = counter(2, 5, 0x0001_0203);
        let written = held.encode();
        assert_eq!(written.len(), 65);
        assert_eq!(written.to_vec(), stored(0x02, 2, 5, 0x0001_0203));
        assert_eq!(Counter::decode(&written), Ok(held));
        assert_eq!(held.usage(), Usage::new(3, 0x0001_0203));
        assert_eq!((held.low(), held.next()), (2, 5));
        assert_eq!((held.last_ms(), held.account()), (77, &account()));
    }

    #[test]
    fn the_time_and_the_account_are_the_last_41_bytes_in_that_order() {
        let written = Counter::checked(0, 1, 27, 0x0102_0304_0506_0708, other_account())
            .unwrap()
            .encode();
        assert_eq!(written[25..33], 0x0102_0304_0506_0708_u64.to_be_bytes());
        assert_eq!(written[33..], other_account());
    }

    #[test]
    fn the_value_sum_must_lie_between_27_and_261_243_bytes_a_row() {
        assert_eq!(
            Counter::decode(&stored(0x02, 0, 4, 108)),
            Ok(counter(0, 4, 108))
        );
        assert_eq!(Counter::decode(&stored(0x02, 0, 4, 107)), Err(malformed()));
        assert_eq!(
            Counter::decode(&stored(0x02, 0, 4, 4 * 261_243)),
            Ok(counter(0, 4, 4 * 261_243))
        );
        assert_eq!(
            Counter::decode(&stored(0x02, 0, 4, 4 * 261_243 + 1)),
            Err(malformed())
        );
        assert_eq!(
            Counter::decode(&stored(0x02, 6, 10, 108)),
            Ok(counter(6, 10, 108)),
            "the rows are next - low, not next"
        );
        assert_eq!(
            Counter::decode(&stored(0x02, 6, 10, 4 * 261_243 + 1)),
            Err(malformed())
        );
    }

    #[test]
    fn a_counter_with_no_row_is_refused_with_any_sum() {
        for (low, next) in [(0, 0), (5, 5), (6, 5), (u64::MAX, 0)] {
            assert_eq!(
                Counter::decode(&stored(0x02, low, next, 27)),
                Err(malformed())
            );
            assert_eq!(
                Counter::decode(&stored(0x02, low, next, 0)),
                Err(malformed())
            );
        }
    }

    #[test]
    fn a_row_count_whose_product_does_not_fit_u64_is_refused_without_overflow() {
        assert_eq!(
            Counter::decode(&stored(0x02, 0, u64::MAX, u64::MAX)),
            Err(malformed())
        );
        assert_eq!(
            Counter::decode(&stored(0x02, 0, u64::MAX / 2, 0)),
            Err(malformed())
        );
    }

    #[test]
    fn another_format_or_length_is_refused_and_the_older_forms_are_not_read() {
        let good = stored(0x02, 0, 1, 27);
        assert_eq!(Counter::decode(&good), Ok(counter(0, 1, 27)));
        assert_eq!(Counter::decode(&stored(0x01, 0, 1, 27)), Err(malformed()));
        assert_eq!(Counter::decode(&stored(0x03, 0, 1, 27)), Err(malformed()));
        assert_eq!(Counter::decode(&stored(0x00, 0, 1, 27)), Err(malformed()));
        assert_eq!(Counter::decode(&good[..64]), Err(malformed()));
        assert_eq!(
            Counter::decode(&[good.clone(), vec![0]].concat()),
            Err(malformed())
        );
        let without_time_and_account: Vec<u8> = good[..25].to_vec();
        assert_eq!(without_time_and_account.len(), 25);
        assert_eq!(
            Counter::decode(&without_time_and_account),
            Err(malformed()),
            "the 25-byte counter is not read"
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
    fn a_row_moves_next_the_sum_and_the_time_and_stops_at_the_end_of_u64() {
        let empty = Counter::empty(account());
        assert_eq!(
            empty.with_row(30, 9),
            Some(Counter::checked(0, 1, 30, 9, account()).unwrap())
        );
        assert_eq!(
            counter(3, 7, 120).with_row(30, 5),
            Some(Counter::checked(3, 8, 150, 5, account()).unwrap()),
            "the time is the one of the new row, also when it is lower"
        );
        assert_eq!(counter(u64::MAX - 5, u64::MAX, 150).with_row(30, 1), None);
        assert_eq!(counter(0, 2, 60).with_row(u64::MAX, 1), None);
    }

    #[test]
    fn a_prune_moves_low_and_the_sum_only() {
        let before = counter(0, 10, 300);
        assert_eq!(before.without_rows_below(4, 100), Ok(counter(4, 10, 200)));
        assert_eq!(
            before.without_rows_below(4, 100).unwrap().last_ms(),
            77,
            "the time of the newest row stays"
        );
        assert_eq!(
            before.without_rows_below(4, 301),
            Err(malformed()),
            "more bytes than the counter holds"
        );
        assert_eq!(
            before.without_rows_below(10, 300),
            Err(malformed()),
            "a prune never empties a conversation"
        );
        assert_eq!(
            before.without_rows_below(4, 0),
            Ok(counter(4, 10, 300)),
            "6 rows of 50 bytes are within 27 to 261 243"
        );
        assert_eq!(
            before.without_rows_below(9, 299),
            Err(malformed()),
            "one row of 1 byte is below 27"
        );
    }

    #[test]
    fn a_counter_is_read_only_under_the_name_of_the_account_it_holds() {
        let held = counter(0, 2, 60).encode();
        let own = names::counter_name(&account());
        assert_eq!(decode_named(&own, &held), Ok(counter(0, 2, 60)));
        assert_eq!(
            decode_named(&names::counter_name(&other_account()), &held),
            Err(malformed()),
            "the counter of account A under the name of account B"
        );
        assert_eq!(
            decode_named("history.v1.n.", &held),
            Err(malformed()),
            "no name but the computed one"
        );
        assert_eq!(
            decode_named(&own.to_uppercase(), &held),
            Err(malformed()),
            "another spelling of the name"
        );
    }
}
