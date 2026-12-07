// SPDX-License-Identifier: AGPL-3.0-only
//! The eviction watermark of the seen message ids (ADR 0021 section 2.6.2, "Seen message ids
//! (receiver)"), as pure values: when a copy whose id is not in the set is refused, and what
//! moves the two marks it is compared with.
//!
//! A sender account has a watermark (the largest sender time of an entry the set gave up to a
//! cap) and the set has a floor (the largest sender time of an entry that expired or was folded).
//! The threshold of an account is the larger of the two. Every copy of one message carries one
//! sender time, so a copy whose id left the set and whose sender time is at or below the threshold
//! is a copy that could be a second display; it is refused. The checks run in a fixed order, the
//! cheap and most general first:
//!
//! 1. [`check_not_ahead`]: a sender time above `now` plus [`AHEAD_LIMIT`]. Reads nothing, so a
//!    sender cannot raise a mark beyond that bound.
//! 2. The id is looked up in the set; a hit is a duplicate, not a refusal (the caller).
//! 3. [`check_above_threshold`]: at or below the threshold of the account.
//!
//! The marks and their transactions are in `pigeon-store`; the clock is the caller's.

use std::time::Duration;

use super::{EXPIRY, TOTAL_CAP};

/// How far ahead of the receiver's clock a sender time may be: one hour. Two honest clocks that
/// both use the mailbox node of the receiver meet its write window of 300 seconds each, so they
/// differ by at most 600 seconds plus the skew of the node; an hour is the largest skew any rule
/// of Pigeon accepts (the clock skew range of the directory), six times that sum.
pub const AHEAD_LIMIT: Duration = Duration::from_hours(1);

/// The most watermarks the set holds: the total cap of the entries, because each watermark stands
/// for at least one entry that was given up.
pub const WATERMARK_CAP: usize = TOTAL_CAP;

/// How many watermarks one fold moves into the floor when the set of watermarks is full: a sixteenth
/// of [`WATERMARK_CAP`], so a range read of the set is paid once per 4 096 new watermarks.
pub const FOLD_BATCH: usize = WATERMARK_CAP / 16;

/// Why a copy whose sender time was read is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two refusals of a sender time; a caller decides what each one means"
)]
pub enum SenderTimeRefusal {
    /// The sender time is above the receiver's clock plus [`AHEAD_LIMIT`].
    SenderTimeAhead,
    /// The id left the set and the sender time is at or below the threshold of its account.
    AtOrBelowWatermark,
}

/// Refuses a sender time above `now_ms` plus [`AHEAD_LIMIT`], both in milliseconds since 1970. A
/// sender time at the limit is admitted.
///
/// # Errors
///
/// [`SenderTimeRefusal::SenderTimeAhead`].
pub fn check_not_ahead(sender_time_ms: u64, now_ms: u64) -> Result<(), SenderTimeRefusal> {
    if sender_time_ms > now_ms.saturating_add(ahead_limit_ms()) {
        Err(SenderTimeRefusal::SenderTimeAhead)
    } else {
        Ok(())
    }
}

/// The threshold of an account: the larger of its watermark and the floor, `None` when neither
/// is set. A mark is never stored as 0, so an absent mark and a mark of 0 are the same.
#[must_use]
pub fn threshold(watermark_ms: Option<u64>, floor_ms: Option<u64>) -> Option<u64> {
    watermark_ms.max(floor_ms)
}

/// Refuses a sender time at or below the threshold of the account.
///
/// # Errors
///
/// [`SenderTimeRefusal::AtOrBelowWatermark`].
pub fn check_above_threshold(
    sender_time_ms: u64,
    watermark_ms: Option<u64>,
    floor_ms: Option<u64>,
) -> Result<(), SenderTimeRefusal> {
    match threshold(watermark_ms, floor_ms) {
        Some(threshold) if sender_time_ms <= threshold => {
            Err(SenderTimeRefusal::AtOrBelowWatermark)
        }
        Some(_) | None => Ok(()),
    }
}

/// The value a mark that stands at `current` is raised to by an entry of `sender_time_ms` that
/// left the set, `None` when nothing is written: a mark only goes up, and never to 0. For a
/// watermark `current` is the threshold of the account, so a watermark that the floor already
/// covers is not written.
#[must_use]
pub fn raised(current: Option<u64>, sender_time_ms: u64) -> Option<u64> {
    (sender_time_ms > current.unwrap_or(0)).then_some(sender_time_ms)
}

/// Whether the watermark `watermark_ms` is old enough to be folded into the floor at `now_ms`: its
/// age is the lifetime of an entry, [`EXPIRY`]. Folding it costs no live copy, because a copy that
/// old by its sender's clock is older than any copy that can still be on the way.
#[must_use]
pub fn is_foldable(watermark_ms: u64, now_ms: u64) -> bool {
    watermark_ms
        .checked_add(EXPIRY.as_secs().saturating_mul(1_000))
        .is_some_and(|folds_at| folds_at <= now_ms)
}

/// The indexes into `watermarks` of the [`FOLD_BATCH`] smallest ones, by value and then by `name`:
/// the watermarks a full set folds into the floor. Fewer than that when `watermarks` is shorter.
#[must_use]
pub fn fold_victims<N: Ord>(watermarks: &[(u64, N)]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..watermarks.len()).collect();
    order.sort_by(|&first, &second| watermarks[first].cmp(&watermarks[second]));
    order.truncate(FOLD_BATCH);
    order
}

/// The mark that stands in for one that was lost: a record that does not read back, or an entry
/// that was deleted unread. No mark is above `now_ms` plus [`AHEAD_LIMIT`] (a sender time above it
/// is refused before it can raise one), so this is the smallest value that still covers every copy
/// the lost one could have covered. The cost is a refusal of every copy up to it, which a sender
/// sees as unacknowledged; a copy is never shown twice.
#[must_use]
pub fn repaired_mark(now_ms: u64) -> u64 {
    now_ms.saturating_add(ahead_limit_ms())
}

/// [`AHEAD_LIMIT`] in milliseconds.
fn ahead_limit_ms() -> u64 {
    AHEAD_LIMIT.as_secs().saturating_mul(1_000)
}

#[cfg(test)]
mod tests;
