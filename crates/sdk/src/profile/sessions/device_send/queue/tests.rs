// SPDX-License-Identifier: AGPL-3.0-only
//! The fallback of the retry jitter: the longest wait, never a number out of the range.

use std::num::NonZeroU64;

use super::longest_draw;

#[test]
fn the_fallback_draw_is_the_largest_number_below_the_bound() {
    for (bound, largest) in [(1, 0), (2, 1), (10, 9), (u64::MAX, u64::MAX - 1)] {
        assert_eq!(longest_draw(NonZeroU64::new(bound).unwrap()), largest);
    }
}
