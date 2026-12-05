// SPDX-License-Identifier: AGPL-3.0-only
//! The arithmetic of the history window over `u64` indexes: which rows a page
//! covers, where the next page starts, how a delete is cut into chunks, and the
//! counter that gives the next index. Pure: no store, no name, no clock.
//!
//! A conversation of `count` messages holds the indexes `0..count`. A page
//! covers `[max(0, cursor - rows), cursor)` where `cursor` is the one the last
//! page gave, or `count` for the first page; it is shown newest first.

use super::{Cursor, MAX_PAGE_ROWS};
use crate::error::{HistoryError, StoreError};

/// The indexes `first..end` one page reads, a half-open range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Window {
    pub(super) first: u64,
    pub(super) end: u64,
}

impl Window {
    /// The window of a page of at most `rows` messages that ends at `cursor`
    /// (`None`: at the end of a conversation of `count` messages).
    ///
    /// # Errors
    /// [`HistoryError::PageSizeOutOfRange`] for `rows` of 0 or above
    /// [`MAX_PAGE_ROWS`]; [`HistoryError::CursorOutOfRange`] for a cursor above
    /// `count`. Both are decided before any row is read.
    pub(super) fn of_page(
        count: u64,
        cursor: Option<Cursor>,
        rows: usize,
    ) -> Result<Self, StoreError> {
        if rows == 0 || rows > MAX_PAGE_ROWS {
            return Err(HistoryError::PageSizeOutOfRange.into());
        }
        let end = cursor.map_or(count, Cursor::value);
        if end > count {
            return Err(HistoryError::CursorOutOfRange.into());
        }
        Ok(Self {
            first: end.saturating_sub(rows as u64),
            end,
        })
    }

    /// How many rows the window covers.
    pub(super) const fn width(&self) -> u64 {
        self.end - self.first
    }

    /// Where the page after this one starts: the lowest index of this page when
    /// older messages are left, `None` when this page reaches index 0.
    pub(super) fn next(&self) -> Option<Cursor> {
        (self.first > 0).then(|| Cursor::new(self.first))
    }
}

/// The windows a delete of `count` messages is cut into, each of at most
/// [`MAX_PAGE_ROWS`] indexes, from index 0 up: no chunk is ever larger than a
/// page read.
pub(super) fn delete_chunks(count: u64) -> impl Iterator<Item = Window> {
    let step = MAX_PAGE_ROWS as u64;
    std::iter::successors(Some(0_u64), move |first| first.checked_add(step))
        .take_while(move |first| *first < count)
        .map(move |first| Window {
            first,
            end: first.saturating_add(step).min(count),
        })
}

/// The one window past the counter that a delete also clears: the rows at
/// `count..count + MAX_PAGE_ROWS`, where a stray row that blocks the next write
/// would sit. Bounded like every other chunk; it never reaches past `u64::MAX`.
pub(super) fn stray_chunk(count: u64) -> Window {
    Window {
        first: count,
        end: count.saturating_add(MAX_PAGE_ROWS as u64),
    }
}

/// The counter after one more message.
///
/// # Errors
/// [`HistoryError::HistoryCounterOverflow`] when `count` is `u64::MAX`.
pub(super) fn counter_after(count: u64) -> Result<u64, StoreError> {
    count
        .checked_add(1)
        .ok_or_else(|| HistoryError::HistoryCounterOverflow.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(first: u64, end: u64) -> Window {
        Window { first, end }
    }

    #[test]
    fn the_first_page_ends_at_the_count_and_reaches_back_by_its_size() {
        assert_eq!(Window::of_page(5, None, 2), Ok(window(3, 5)));
        assert_eq!(Window::of_page(5, None, 100), Ok(window(0, 5)));
        assert_eq!(Window::of_page(0, None, 50), Ok(window(0, 0)));
    }

    #[test]
    fn a_cursor_moves_the_end_and_five_rows_in_pages_of_two_give_three_pages() {
        let first = Window::of_page(5, None, 2).unwrap();
        assert_eq!((first.width(), first.next()), (2, Some(Cursor::new(3))));
        let second = Window::of_page(5, first.next(), 2).unwrap();
        assert_eq!(second, window(1, 3));
        assert_eq!(second.next(), Some(Cursor::new(1)));
        let third = Window::of_page(5, second.next(), 2).unwrap();
        assert_eq!(
            (third, third.width(), third.next()),
            (window(0, 1), 1, None)
        );
    }

    #[test]
    fn a_page_that_reaches_index_zero_has_no_next_cursor() {
        assert_eq!(Window::of_page(2, None, 2).unwrap().next(), None);
        assert_eq!(
            Window::of_page(3, None, 2).unwrap().next(),
            Some(Cursor::new(1))
        );
    }

    #[test]
    fn the_cursor_zero_is_an_empty_page_and_the_count_is_the_first_page() {
        let empty = Window::of_page(5, Some(Cursor::new(0)), 2).unwrap();
        assert_eq!((empty.width(), empty.next()), (0, None));
        assert_eq!(
            Window::of_page(5, Some(Cursor::new(5)), 2),
            Window::of_page(5, None, 2)
        );
    }

    #[test]
    fn a_cursor_above_the_count_is_refused() {
        assert_eq!(
            Window::of_page(5, Some(Cursor::new(6)), 2),
            Err(HistoryError::CursorOutOfRange.into())
        );
        assert_eq!(
            Window::of_page(0, Some(Cursor::new(1)), 2),
            Err(HistoryError::CursorOutOfRange.into())
        );
        assert_eq!(
            Window::of_page(u64::MAX, Some(Cursor::new(u64::MAX)), 100)
                .unwrap()
                .end,
            u64::MAX
        );
    }

    #[test]
    fn a_page_size_of_zero_or_above_the_maximum_is_refused_before_the_cursor() {
        let refused = Err(HistoryError::PageSizeOutOfRange.into());
        assert_eq!(Window::of_page(5, None, 0), refused);
        assert_eq!(Window::of_page(5, None, MAX_PAGE_ROWS + 1), refused);
        assert_eq!(Window::of_page(5, Some(Cursor::new(9)), 0), refused);
        assert!(Window::of_page(5, None, MAX_PAGE_ROWS).is_ok());
        assert!(Window::of_page(5, None, 1).is_ok());
    }

    #[test]
    fn a_delete_is_cut_into_chunks_of_the_page_maximum_that_cover_every_index() {
        assert_eq!(delete_chunks(0).count(), 0);
        assert_eq!(delete_chunks(1).collect::<Vec<_>>(), [window(0, 1)]);
        assert_eq!(delete_chunks(100).collect::<Vec<_>>(), [window(0, 100)]);
        assert_eq!(
            delete_chunks(101).collect::<Vec<_>>(),
            [window(0, 100), window(100, 101)]
        );
        assert_eq!(
            delete_chunks(250).collect::<Vec<_>>(),
            [window(0, 100), window(100, 200), window(200, 250)]
        );
    }

    #[test]
    fn the_stray_chunk_starts_at_the_counter_and_is_as_wide_as_a_page() {
        assert_eq!(stray_chunk(0), window(0, 100));
        assert_eq!(stray_chunk(250), window(250, 350));
        assert_eq!(
            stray_chunk(u64::MAX - 10),
            window(u64::MAX - 10, u64::MAX),
            "it stops at the largest index"
        );
    }

    #[test]
    fn the_counter_goes_up_by_one_and_stops_at_the_largest_value() {
        assert_eq!(counter_after(0), Ok(1));
        assert_eq!(counter_after(u64::MAX - 1), Ok(u64::MAX));
        assert_eq!(
            counter_after(u64::MAX),
            Err(HistoryError::HistoryCounterOverflow.into())
        );
    }
}
