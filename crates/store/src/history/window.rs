// SPDX-License-Identifier: AGPL-3.0-only
//! The arithmetic of the history window over `u64` indexes: which rows a page
//! covers, where the next page starts, and how a delete is cut into chunks. Pure: no store, no
//! name, no clock.
//!
//! A conversation holds the indexes `low..next`: `low` is 0 until a retention prune moves it up and
//! `next` is the index the next message takes. A page covers `[max(low, cursor - rows), cursor)`
//! where `cursor` is the one the last page gave, or `next` for the first page; it is shown newest
//! first. A cursor at or below `low` is an empty page.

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
    /// (`None`: at the end of a conversation whose rows are `low..next`).
    ///
    /// # Errors
    /// [`HistoryError::PageSizeOutOfRange`] for `rows` of 0 or above
    /// [`MAX_PAGE_ROWS`]; [`HistoryError::CursorOutOfRange`] for a cursor above
    /// `next`. Both are decided before any row is read.
    pub(super) fn of_page(
        low: u64,
        next: u64,
        cursor: Option<Cursor>,
        rows: usize,
    ) -> Result<Self, StoreError> {
        if rows == 0 || rows > MAX_PAGE_ROWS {
            return Err(HistoryError::PageSizeOutOfRange.into());
        }
        let end = cursor.map_or(next, Cursor::value);
        if end > next {
            return Err(HistoryError::CursorOutOfRange.into());
        }
        if end <= low {
            return Ok(Self { first: end, end });
        }
        Ok(Self {
            first: end.saturating_sub(rows as u64).max(low),
            end,
        })
    }

    /// How many rows the window covers.
    pub(super) const fn width(&self) -> u64 {
        self.end - self.first
    }

    /// Where the page after this one starts: the lowest index of this page when
    /// older messages are left (above `low`), `None` when this page reaches `low`.
    pub(super) fn next(&self, low: u64) -> Option<Cursor> {
        (self.first > low).then(|| Cursor::new(self.first))
    }
}

/// The windows a delete of the rows `low..next` is cut into, each of at most
/// [`MAX_PAGE_ROWS`] indexes, from `low` up: no chunk is ever larger than a
/// page read.
pub(super) fn delete_chunks(low: u64, next: u64) -> impl Iterator<Item = Window> {
    let step = MAX_PAGE_ROWS as u64;
    std::iter::successors(Some(low), move |first| first.checked_add(step))
        .take_while(move |first| *first < next)
        .map(move |first| Window {
            first,
            end: first.saturating_add(step).min(next),
        })
}

/// The one window past the counter that a delete also clears: the rows at
/// `next..next + MAX_PAGE_ROWS`, where a stray row that blocks the next write
/// would sit. Bounded like every other chunk; it never reaches past `u64::MAX`.
pub(super) fn stray_chunk(next: u64) -> Window {
    Window {
        first: next,
        end: next.saturating_add(MAX_PAGE_ROWS as u64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(first: u64, end: u64) -> Window {
        Window { first, end }
    }

    #[test]
    fn the_first_page_ends_at_next_and_reaches_back_by_its_size() {
        assert_eq!(Window::of_page(0, 5, None, 2), Ok(window(3, 5)));
        assert_eq!(Window::of_page(0, 5, None, 100), Ok(window(0, 5)));
        assert_eq!(Window::of_page(0, 0, None, 50), Ok(window(0, 0)));
    }

    #[test]
    fn a_cursor_moves_the_end_and_five_rows_in_pages_of_two_give_three_pages() {
        let first = Window::of_page(0, 5, None, 2).unwrap();
        assert_eq!((first.width(), first.next(0)), (2, Some(Cursor::new(3))));
        let second = Window::of_page(0, 5, first.next(0), 2).unwrap();
        assert_eq!(second, window(1, 3));
        assert_eq!(second.next(0), Some(Cursor::new(1)));
        let third = Window::of_page(0, 5, second.next(0), 2).unwrap();
        assert_eq!(
            (third, third.width(), third.next(0)),
            (window(0, 1), 1, None)
        );
    }

    #[test]
    fn a_page_that_reaches_the_lowest_row_has_no_next_cursor() {
        assert_eq!(Window::of_page(0, 2, None, 2).unwrap().next(0), None);
        assert_eq!(
            Window::of_page(0, 3, None, 2).unwrap().next(0),
            Some(Cursor::new(1))
        );
    }

    #[test]
    fn a_page_never_reaches_below_low_and_the_cursor_of_the_last_page_is_none() {
        let first = Window::of_page(4, 9, None, 3).unwrap();
        assert_eq!(first, window(6, 9));
        assert_eq!(first.next(4), Some(Cursor::new(6)));
        let second = Window::of_page(4, 9, first.next(4), 3).unwrap();
        assert_eq!(second, window(4, 6), "two rows are left above low");
        assert_eq!((second.width(), second.next(4)), (2, None));
        assert_eq!(
            Window::of_page(4, 9, None, 5).unwrap(),
            window(4, 9),
            "a page of exactly the rows held"
        );
        assert_eq!(Window::of_page(4, 9, None, 100).unwrap(), window(4, 9));
    }

    #[test]
    fn a_cursor_at_or_below_low_is_an_empty_page_with_no_next_cursor() {
        for cursor in [0, 3, 4] {
            let empty = Window::of_page(4, 9, Some(Cursor::new(cursor)), 2).unwrap();
            assert_eq!((empty.width(), empty.next(4)), (0, None), "cursor {cursor}");
        }
        let one_above = Window::of_page(4, 9, Some(Cursor::new(5)), 2).unwrap();
        assert_eq!(one_above, window(4, 5));
        assert_eq!(one_above.next(4), None);
    }

    #[test]
    fn the_cursor_zero_is_an_empty_page_and_next_is_the_first_page() {
        let empty = Window::of_page(0, 5, Some(Cursor::new(0)), 2).unwrap();
        assert_eq!((empty.width(), empty.next(0)), (0, None));
        assert_eq!(
            Window::of_page(0, 5, Some(Cursor::new(5)), 2),
            Window::of_page(0, 5, None, 2)
        );
    }

    #[test]
    fn a_cursor_above_next_is_refused() {
        assert_eq!(
            Window::of_page(0, 5, Some(Cursor::new(6)), 2),
            Err(HistoryError::CursorOutOfRange.into())
        );
        assert_eq!(
            Window::of_page(0, 0, Some(Cursor::new(1)), 2),
            Err(HistoryError::CursorOutOfRange.into())
        );
        assert_eq!(
            Window::of_page(7, 9, Some(Cursor::new(10)), 2),
            Err(HistoryError::CursorOutOfRange.into())
        );
        assert_eq!(
            Window::of_page(0, u64::MAX, Some(Cursor::new(u64::MAX)), 100)
                .unwrap()
                .end,
            u64::MAX
        );
    }

    #[test]
    fn a_page_size_of_zero_or_above_the_maximum_is_refused_before_the_cursor() {
        let refused = Err(HistoryError::PageSizeOutOfRange.into());
        assert_eq!(Window::of_page(0, 5, None, 0), refused);
        assert_eq!(Window::of_page(0, 5, None, MAX_PAGE_ROWS + 1), refused);
        assert_eq!(Window::of_page(0, 5, Some(Cursor::new(9)), 0), refused);
        assert!(Window::of_page(0, 5, None, MAX_PAGE_ROWS).is_ok());
        assert!(Window::of_page(0, 5, None, 1).is_ok());
    }

    #[test]
    fn a_delete_is_cut_into_chunks_of_the_page_maximum_that_cover_every_index() {
        assert_eq!(delete_chunks(0, 0).count(), 0);
        assert_eq!(delete_chunks(0, 1).collect::<Vec<_>>(), [window(0, 1)]);
        assert_eq!(delete_chunks(0, 100).collect::<Vec<_>>(), [window(0, 100)]);
        assert_eq!(
            delete_chunks(0, 101).collect::<Vec<_>>(),
            [window(0, 100), window(100, 101)]
        );
        assert_eq!(
            delete_chunks(0, 250).collect::<Vec<_>>(),
            [window(0, 100), window(100, 200), window(200, 250)]
        );
    }

    #[test]
    fn a_delete_starts_at_low_and_a_conversation_with_no_row_has_no_chunk() {
        assert_eq!(
            delete_chunks(30, 250).collect::<Vec<_>>(),
            [window(30, 130), window(130, 230), window(230, 250)]
        );
        assert_eq!(delete_chunks(30, 31).collect::<Vec<_>>(), [window(30, 31)]);
        assert_eq!(delete_chunks(30, 30).count(), 0);
        assert_eq!(delete_chunks(31, 30).count(), 0);
    }

    #[test]
    fn the_stray_chunk_starts_at_next_and_is_as_wide_as_a_page() {
        assert_eq!(stray_chunk(0), window(0, 100));
        assert_eq!(stray_chunk(250), window(250, 350));
        assert_eq!(
            stray_chunk(u64::MAX - 10),
            window(u64::MAX - 10, u64::MAX),
            "it stops at the largest index"
        );
    }
}
