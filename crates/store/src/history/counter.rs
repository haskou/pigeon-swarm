// SPDX-License-Identifier: AGPL-3.0-only
//! The counter of one conversation: format `0x03`, then six `u64` big endian and the 32 bytes of
//! the account, 81 bytes in all: the lowest live index `low`, the index `next` the next message
//! takes, the sum of the counted lengths of the rows, the local time of row `next - 1`, the first
//! index not read yet `read`, and the number of received rows from `read` on, `unread`. A prune
//! moves `low`, never `next`, so an index is never used twice; no prune and no mark moves the time.
//!
//! The reader refuses every other length and format byte, `low >= next` (a conversation with no
//! row has no counter), a sum that the rows cannot have (27 to 261 243 bytes a row), a `read`
//! outside `low..=next` and an `unread` above `next - read`, so one tally has one encoding. The
//! name of a counter is computed from the account it holds and compared with the name it was read
//! under, never parsed ([`decode_named`]). The total has its own layout (`total.rs`).

use pigeon_core::history::charge::Usage;
use pigeon_core::record::{LayoutError, RecordReader};
use pigeon_crypto::account::ACCOUNT_ID_LEN;

use super::record::{LARGEST_COUNTED_LEN, SMALLEST_VALUE_LEN};
use super::{Direction, names};
use crate::database::RawRecords;
use crate::error::{HistoryError, StoreError};

/// The only format byte of a counter.
const FORMAT: u8 = 0x03;

/// The length of a counter.
const LEN: usize = 1 + 6 * 8 + ACCOUNT_ID_LEN;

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

/// The numbers of a conversation that has a row, as its counter stores them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Tallies {
    /// The lowest live index.
    pub(super) low: u64,
    /// The index the next message takes.
    pub(super) next: u64,
    /// What the rows add up to, as the bounds count them.
    pub(super) value_bytes: u64,
    /// The local time of row `next - 1` in milliseconds.
    pub(super) last_ms: u64,
    /// The first index not read yet: the user read every row below it.
    pub(super) read: u64,
    /// The received rows at `read` and above.
    pub(super) unread: u64,
}

/// The tallies of one conversation and the account it belongs to. Built only by
/// [`Counter::checked`] and [`Counter::empty`], so the invariants of the layout hold for every
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counter {
    tallies: Tallies,
    account: [u8; ACCOUNT_ID_LEN],
}

impl Counter {
    /// The counter of the conversation with `account` when it has no row: the one value that has
    /// `low == next`, never stored.
    pub(super) const fn empty(account: [u8; ACCOUNT_ID_LEN]) -> Self {
        Self {
            tallies: Tallies {
                low: 0,
                next: 0,
                value_bytes: 0,
                last_ms: 0,
                read: 0,
                unread: 0,
            },
            account,
        }
    }

    /// The counter of the conversation with `account` whose numbers are `tallies`.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] for numbers no sequence of writes makes.
    pub(super) fn checked(
        tallies: Tallies,
        account: [u8; ACCOUNT_ID_LEN],
    ) -> Result<Self, StoreError> {
        let Tallies {
            low,
            next,
            value_bytes,
            read,
            unread,
            ..
        } = tallies;
        let has_rows = low < next && value_bytes_fit(next - low, value_bytes);
        let place_fits = (low..=next).contains(&read) && unread <= next - read;
        if has_rows && place_fits {
            Ok(Self { tallies, account })
        } else {
            Err(malformed())
        }
    }

    /// The lowest live index.
    pub(super) const fn low(&self) -> u64 {
        self.tallies.low
    }

    /// The index the next message takes.
    pub(super) const fn next(&self) -> u64 {
        self.tallies.next
    }

    /// The local time of row `next - 1` in milliseconds, 0 for a conversation with no row.
    pub(super) const fn last_ms(&self) -> u64 {
        self.tallies.last_ms
    }

    /// The first index not read yet: the user read every row below it.
    pub(super) const fn read(&self) -> u64 {
        self.tallies.read
    }

    /// The received rows at [`Counter::read`] and above.
    pub(super) const fn unread(&self) -> u64 {
        self.tallies.unread
    }

    /// The account the conversation belongs to.
    pub(super) const fn account(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account
    }

    /// The rows and the value bytes the bounds count.
    pub(super) const fn usage(&self) -> Usage {
        Usage::new(self.next() - self.low(), self.tallies.value_bytes)
    }

    /// The counter after one more row of `direction` and `value_len` bytes at `next`, written at
    /// `time_ms`: a received row is one more unread, a sent row is not and moves no place. `None`
    /// when an index or a sum would pass `u64::MAX`.
    pub(super) fn with_row(
        &self,
        direction: Direction,
        value_len: u64,
        time_ms: u64,
    ) -> Option<Self> {
        let received = u64::from(direction == Direction::Received);
        Some(Self {
            tallies: Tallies {
                next: self.next().checked_add(1)?,
                value_bytes: self.tallies.value_bytes.checked_add(value_len)?,
                last_ms: time_ms,
                unread: self.unread().checked_add(received)?,
                ..self.tallies
            },
            account: self.account,
        })
    }

    /// The counter once the rows below `new_low` are gone, which added `removed_bytes` and held
    /// `removed_unread` received rows not read yet. A place below `new_low` moves up to it.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] when the result is not a counter the writer writes.
    pub(super) fn without_rows_below(
        &self,
        new_low: u64,
        removed_bytes: u64,
        removed_unread: u64,
    ) -> Result<Self, StoreError> {
        let held = self.tallies;
        let tallies = Tallies {
            low: new_low,
            value_bytes: less(held.value_bytes, removed_bytes)?,
            read: held.read.max(new_low),
            unread: less(held.unread, removed_unread)?,
            ..held
        };
        Self::checked(tallies, self.account)
    }

    /// The counter once the user read every row below `end`, `received` of which are received
    /// rows that were not read yet.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] when the result is not a counter the writer writes.
    pub(super) fn read_below(&self, end: u64, received: u64) -> Result<Self, StoreError> {
        let tallies = Tallies {
            read: end,
            unread: less(self.unread(), received)?,
            ..self.tallies
        };
        Self::checked(tallies, self.account)
    }

    /// The value of the counter.
    pub(super) fn encode(&self) -> [u8; LEN] {
        let held = self.tallies;
        let mut value = [FORMAT; LEN];
        value[1..9].copy_from_slice(&held.low.to_be_bytes());
        value[9..17].copy_from_slice(&held.next.to_be_bytes());
        value[17..25].copy_from_slice(&held.value_bytes.to_be_bytes());
        value[25..33].copy_from_slice(&held.last_ms.to_be_bytes());
        value[33..41].copy_from_slice(&held.read.to_be_bytes());
        value[41..49].copy_from_slice(&held.unread.to_be_bytes());
        value[49..].copy_from_slice(&self.account);
        value
    }

    /// The counter a stored value holds.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] for any value the writer would not write.
    pub(super) fn decode(value: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open_exact(value, FORMAT, LEN).map_err(layout)?;
        // The fields are read in the order they are written here.
        let tallies = Tallies {
            low: reader.u64().map_err(layout)?,
            next: reader.u64().map_err(layout)?,
            value_bytes: reader.u64().map_err(layout)?,
            last_ms: reader.u64().map_err(layout)?,
            read: reader.u64().map_err(layout)?,
            unread: reader.u64().map_err(layout)?,
        };
        let account = reader.array::<ACCOUNT_ID_LEN>().map_err(layout)?;
        Self::checked(tallies, account)
    }
}

/// `held` less `gone`: a counter never gives back more than it holds.
fn less(held: u64, gone: u64) -> Result<u64, StoreError> {
    held.checked_sub(gone).ok_or_else(malformed)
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

    /// The numbers of the rows `low..next`, written at 77, none of them read and all of them sent.
    fn tallies(low: u64, next: u64, value_bytes: u64) -> Tallies {
        Tallies {
            low,
            next,
            value_bytes,
            last_ms: 77,
            read: low,
            unread: 0,
        }
    }

    fn counter(low: u64, next: u64, value_bytes: u64) -> Counter {
        Counter::checked(tallies(low, next, value_bytes), account()).unwrap()
    }

    /// The counter of the rows 3 to 9 with the first index not read yet and the unread rows.
    fn seven_rows(read: u64, unread: u64) -> Result<Counter, StoreError> {
        let tallies = Tallies {
            read,
            unread,
            ..tallies(3, 10, 300)
        };
        Counter::checked(tallies, account())
    }

    /// A stored value: `format`, the six numbers and the account, as the layout says.
    fn value(format: u8, held: Tallies, account: [u8; ACCOUNT_ID_LEN]) -> Vec<u8> {
        let mut value = vec![format];
        for number in [
            held.low,
            held.next,
            held.value_bytes,
            held.last_ms,
            held.read,
            held.unread,
        ] {
            value.extend_from_slice(&number.to_be_bytes());
        }
        value.extend_from_slice(&account);
        value
    }

    fn stored(low: u64, next: u64, value_bytes: u64) -> Vec<u8> {
        value(0x03, tallies(low, next, value_bytes), account())
    }

    #[test]
    fn a_counter_is_81_bytes_and_reads_back_as_written() {
        let numbers = Tallies {
            low: 2,
            next: 9,
            value_bytes: 0x0001_0203,
            last_ms: 0x0102_0304_0506_0708,
            read: 4,
            unread: 3,
        };
        let held = Counter::checked(numbers, other_account()).unwrap();
        let written = held.encode();
        assert_eq!(written.len(), 81);
        assert_eq!(written.to_vec(), value(0x03, numbers, other_account()));
        assert_eq!(Counter::decode(&written), Ok(held));
        assert_eq!(held.usage(), Usage::new(7, 0x0001_0203));
        assert_eq!((held.low(), held.next()), (2, 9));
        assert_eq!((held.read(), held.unread()), (4, 3));
        assert_eq!(
            (held.last_ms(), held.account()),
            (0x0102_0304_0506_0708, &other_account())
        );
    }

    #[test]
    fn the_value_sum_must_lie_between_27_and_261_243_bytes_a_row() {
        assert_eq!(Counter::decode(&stored(0, 4, 108)), Ok(counter(0, 4, 108)));
        assert_eq!(Counter::decode(&stored(0, 4, 107)), Err(malformed()));
        assert_eq!(
            Counter::decode(&stored(0, 4, 4 * 261_243)),
            Ok(counter(0, 4, 4 * 261_243))
        );
        assert_eq!(
            Counter::decode(&stored(0, 4, 4 * 261_243 + 1)),
            Err(malformed())
        );
        assert_eq!(
            Counter::decode(&stored(6, 10, 108)),
            Ok(counter(6, 10, 108)),
            "the rows are next - low, not next"
        );
        assert_eq!(
            Counter::decode(&stored(6, 10, 4 * 261_243 + 1)),
            Err(malformed())
        );
    }

    #[test]
    fn a_counter_with_no_row_is_refused_with_any_sum() {
        for (low, next) in [(0, 0), (5, 5), (6, 5), (u64::MAX, 0)] {
            assert_eq!(Counter::decode(&stored(low, next, 27)), Err(malformed()));
            assert_eq!(Counter::decode(&stored(low, next, 0)), Err(malformed()));
        }
    }

    #[test]
    fn a_row_count_whose_product_does_not_fit_u64_is_refused_without_overflow() {
        assert_eq!(
            Counter::decode(&stored(0, u64::MAX, u64::MAX)),
            Err(malformed())
        );
        assert_eq!(
            Counter::decode(&stored(0, u64::MAX / 2, 0)),
            Err(malformed())
        );
    }

    #[test]
    fn a_place_below_low_or_above_next_is_refused() {
        assert_eq!(seven_rows(2, 0), Err(malformed()));
        assert!(seven_rows(3, 0).is_ok(), "nothing read yet");
        assert!(seven_rows(10, 0).is_ok(), "every row read");
        assert_eq!(seven_rows(11, 0), Err(malformed()));
    }

    #[test]
    fn an_unread_count_above_the_rows_after_the_place_is_refused() {
        assert!(seven_rows(3, 7).is_ok(), "every row received and unread");
        assert_eq!(seven_rows(3, 8), Err(malformed()));
        assert!(seven_rows(8, 2).is_ok());
        assert_eq!(seven_rows(8, 3), Err(malformed()));
        assert_eq!(seven_rows(10, 1), Err(malformed()), "nothing after it");
    }

    #[test]
    fn another_format_or_length_is_refused() {
        let good = stored(0, 1, 27);
        assert_eq!(Counter::decode(&good), Ok(counter(0, 1, 27)));
        for format in [0x00, 0x01, 0x02, 0x04] {
            let other = value(format, tallies(0, 1, 27), account());
            assert_eq!(Counter::decode(&other), Err(malformed()), "{format}");
        }
        assert_eq!(Counter::decode(&good[..80]), Err(malformed()));
        assert_eq!(Counter::decode(&[good, vec![0]].concat()), Err(malformed()));
        assert_eq!(Counter::decode(&[]), Err(malformed()));
    }

    #[test]
    fn the_65_byte_counter_is_not_read() {
        for format in [0x02, 0x03] {
            let mut without_place = stored(0, 1, 27)[..33].to_vec();
            without_place[0] = format;
            without_place.extend_from_slice(&account());
            assert_eq!(without_place.len(), 65);
            assert_eq!(Counter::decode(&without_place), Err(malformed()));
        }
    }

    #[test]
    fn a_row_moves_next_the_sum_and_the_time_and_stops_at_the_end_of_u64() {
        let sent = Direction::Sent;
        let expected = |held: Counter, last_ms| {
            let tallies = Tallies {
                last_ms,
                ..held.tallies
            };
            Some(Counter::checked(tallies, account()).unwrap())
        };
        assert_eq!(
            Counter::empty(account()).with_row(sent, 30, 9),
            expected(counter(0, 1, 30), 9)
        );
        assert_eq!(
            counter(3, 7, 120).with_row(sent, 30, 5),
            expected(counter(3, 8, 150), 5),
            "the time is the one of the new row, also when it is lower"
        );
        assert_eq!(
            counter(u64::MAX - 5, u64::MAX, 150).with_row(sent, 30, 1),
            None
        );
        assert_eq!(counter(0, 2, 60).with_row(sent, u64::MAX, 1), None);
    }

    #[test]
    fn a_received_row_adds_one_unread_and_a_sent_row_adds_none() {
        let held = seven_rows(8, 1).unwrap();
        let received = held.with_row(Direction::Received, 30, 1).unwrap();
        assert_eq!((received.read(), received.unread()), (8, 2));
        let sent = held.with_row(Direction::Sent, 30, 1).unwrap();
        assert_eq!((sent.read(), sent.unread()), (8, 1));
        let first = Counter::empty(account())
            .with_row(Direction::Received, 30, 1)
            .unwrap();
        assert_eq!((first.read(), first.unread()), (0, 1));
    }

    #[test]
    fn a_prune_moves_low_and_the_sum_only() {
        let before = Counter::checked(
            Tallies {
                read: 9,
                ..tallies(0, 10, 300)
            },
            account(),
        )
        .unwrap();
        let after = |low, value_bytes| {
            let tallies = Tallies {
                low,
                value_bytes,
                ..before.tallies
            };
            Counter::checked(tallies, account())
        };
        assert_eq!(before.without_rows_below(4, 100, 0), after(4, 200));
        assert_eq!(
            before.without_rows_below(4, 301, 0),
            Err(malformed()),
            "more bytes than the counter holds"
        );
        assert_eq!(
            before.without_rows_below(10, 300, 0),
            Err(malformed()),
            "a prune never empties a conversation"
        );
        assert_eq!(
            before.without_rows_below(4, 0, 0),
            after(4, 300),
            "6 rows of 50 bytes are within 27 to 261 243"
        );
        assert_eq!(
            before.without_rows_below(9, 299, 0),
            Err(malformed()),
            "one row of 1 byte is below 27"
        );
    }

    #[test]
    fn a_prune_past_the_place_moves_the_place_up_to_low_and_takes_the_unread_rows_off() {
        let held = seven_rows(5, 4).unwrap();
        let place = |counter: Counter| (counter.read(), counter.unread());
        let below = held.without_rows_below(5, 60, 0).unwrap();
        assert_eq!(place(below), (5, 4), "up to the place");
        let past = held.without_rows_below(7, 120, 2).unwrap();
        assert_eq!(place(past), (7, 2));
        assert_eq!(
            held.without_rows_below(7, 120, 5),
            Err(malformed()),
            "more unread rows than the counter holds"
        );
    }

    #[test]
    fn a_read_moves_the_place_and_takes_the_received_rows_below_it_off() {
        let held = seven_rows(3, 5).unwrap();
        assert_eq!(held.read_below(6, 2), seven_rows(6, 3));
        assert_eq!(held.read_below(10, 5), seven_rows(10, 0));
        assert_eq!(held.read_below(6, 6), Err(malformed()), "more than it has");
        assert_eq!(
            held.read_below(6, 0),
            Err(malformed()),
            "five unread rows do not fit the four rows left"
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
