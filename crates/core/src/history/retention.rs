// SPDX-License-Identifier: AGPL-3.0-only
//! The optional retention of the local history: how many of the newest rows of each conversation
//! are kept ([`RetentionSetting`]), the pure verdict on one chunk of the prune
//! ([`prune_verdict`]). Retention is off unless the user sets it; the rows, the records and the
//! transaction that applies the verdict live in `pigeon-store`, the schedule in `pigeon-sdk`
//! (ADR 0028 section 2.10) with the due rule of [`crate::schedule::period_elapsed`].
//!
//! The verdict checks, in this order, the cheapest and most general first:
//! 1. a copy of the account may still go out: [`SkipReason::UnfinishedCopy`];
//! 2. the conversation holds no more rows than the setting keeps: [`SkipReason::WithinSetting`];
//! 3. the lowest live row is at or above the lowest row an awaiting copy reads back, so the range
//!    would be empty: [`SkipReason::AtFloor`].
//!
//! Otherwise it is a [`PruneRange`] of at most [`PRUNE_CHUNK_ROWS`] rows that stops below the
//! floor and leaves the newest `N` rows.

use std::time::Duration;

/// The fewest rows a retention rule may keep.
pub const MIN_RETENTION_ROWS: u32 = 100;

/// The most rows a retention rule may keep.
pub const MAX_RETENTION_ROWS: u32 = 100_000;

/// The most rows one chunk of the prune deletes: the width of a page and of a delete chunk of the
/// store, so no transaction of the prune is larger than a page read.
pub const PRUNE_CHUNK_ROWS: u64 = 100;

/// How often the prune of every conversation runs while retention is on: once after the first
/// receive round of an open, then once per period, and at once when the user turns retention on
/// or lowers the count.
pub const PRUNE_PERIOD: Duration = Duration::from_hours(24);

/// Why a [`RetentionSetting`] was refused. Carries no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RetentionError {
    /// The count is outside [`MIN_RETENTION_ROWS`] to [`MAX_RETENTION_ROWS`].
    #[error("the number of rows to keep is outside 100 to 100 000")]
    OutOfRange,
}

/// How many of the newest rows of each 1:1 conversation the history keeps once retention is on.
/// Built only by [`RetentionSetting::new`], never clamped: a value outside the range is refused.
/// Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionSetting {
    rows: u32,
}

impl RetentionSetting {
    /// The setting that keeps the newest `rows` rows of each conversation.
    ///
    /// # Errors
    /// [`RetentionError::OutOfRange`] outside `100..=100 000`.
    pub const fn new(rows: u32) -> Result<Self, RetentionError> {
        if rows < MIN_RETENTION_ROWS || rows > MAX_RETENTION_ROWS {
            return Err(RetentionError::OutOfRange);
        }
        Ok(Self { rows })
    }

    /// The number of rows kept.
    #[must_use]
    pub const fn rows(self) -> u32 {
        self.rows
    }
}

/// What the store reads for one chunk of the prune of one conversation, all in the transaction of
/// the chunk. The rows of the conversation are the indexes `low..next`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneFacts {
    /// The lowest live index.
    pub low: u64,
    /// The index the next message takes.
    pub next: u64,
    /// The lowest history index that a copy awaiting its acknowledgement reads back, `None` when
    /// no copy awaits one.
    pub floor: Option<u64>,
    /// Whether the account has a pending outbox row, or a queued one that may still go out.
    pub unfinished_copy: bool,
}

/// Why a chunk deletes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// A copy of the account may still go out and read a row back.
    UnfinishedCopy,
    /// The conversation holds no more rows than the setting keeps.
    WithinSetting,
    /// The first row to go is at or above the lowest row an awaiting copy reads back.
    AtFloor,
}

/// The rows one chunk deletes: the indexes `first..end`, between 1 and [`PRUNE_CHUNK_ROWS`] of
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneRange {
    first: u64,
    end: u64,
}

impl PruneRange {
    /// The first index deleted: the lowest live index.
    #[must_use]
    pub const fn first(self) -> u64 {
        self.first
    }

    /// One above the last index deleted.
    #[must_use]
    pub const fn end(self) -> u64 {
        self.end
    }

    /// How many rows the range holds.
    #[must_use]
    pub const fn width(self) -> u64 {
        self.end - self.first
    }
}

/// The verdict on one chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneVerdict {
    /// Delete this range, then ask again.
    Prune(PruneRange),
    /// Delete nothing now.
    Skip(SkipReason),
}

/// The verdict on one chunk of the conversation described by `facts` under `setting`: the order of
/// the checks is the one of the module doc.
#[must_use]
pub fn prune_verdict(setting: RetentionSetting, facts: PruneFacts) -> PruneVerdict {
    if facts.unfinished_copy {
        return PruneVerdict::Skip(SkipReason::UnfinishedCopy);
    }
    let kept = u64::from(setting.rows());
    let rows = facts.next.saturating_sub(facts.low);
    if rows <= kept {
        return PruneVerdict::Skip(SkipReason::WithinSetting);
    }
    let chunk_end = facts.low.saturating_add(PRUNE_CHUNK_ROWS);
    let keeps_newest = facts.next - kept;
    let end = chunk_end
        .min(keeps_newest)
        .min(facts.floor.unwrap_or(u64::MAX));
    if end <= facts.low {
        return PruneVerdict::Skip(SkipReason::AtFloor);
    }
    PruneVerdict::Prune(PruneRange {
        first: facts.low,
        end,
    })
}

#[cfg(test)]
mod tests;
