// SPDX-License-Identifier: AGPL-3.0-only
//! The eviction watermark and the floor of the set of seen message ids (ADR 0021 section 2.6.2,
//! "Seen message ids (receiver)"): the records that a copy whose id left the set is compared with.
//! The rule that compares is `pigeon_core::seen_messages::watermark`; this module keeps the
//! invariant it needs, in the transaction that gives an entry up:
//!
//! - the watermark of an account is at least the sender time of every entry that a cap gave up
//!   (`raise_account_in`, called by `evict.rs`);
//! - the floor is at least the sender time of every entry that expired and of every watermark that
//!   was folded (`raise_floor_in`, called by `sweep.rs` and by the fold of a full set);
//! - neither goes down, and neither is written at 0 or at a value the threshold already covers.
//!
//! A mark is never deleted for being damaged, and never lowered. The sweep rewrites a floor or a
//! watermark that does not read back as the repaired mark of its clock (`repair_in`), and an entry
//! that a range read deletes as malformed raises the floor to the same value (`lost_in`): what the
//! lost record could have covered stays covered, at the cost of refusing the copies up to the
//! repaired mark. A range read outside the sweep skips a damaged watermark and counts it; an
//! insert trusts a count that reads back, and the sweep checks it against the rows.
//! At most [`WATERMARK_CAP`] watermarks are held: the insert of one more folds the
//! [`FOLD_BATCH`](pigeon_core::seen_messages::watermark::FOLD_BATCH) smallest into the floor in
//! that transaction. The sweep folds a watermark of the age of an entry and deletes the ones the
//! floor covers (`plan_in`, `apply_chunk_in`). A record that is not exactly what this module writes
//! is [`crate::error::SeenMessageError::SeenMessageMalformed`] at a point read; a row whose name is
//! none that this module writes is deleted by a range read, and the count is rebuilt from the rows
//! when it is missing or damaged. No history write or delete reaches these records.

use pigeon_core::seen_messages::watermark::{
    WATERMARK_CAP, fold_victims, is_foldable, raised, repaired_mark, threshold,
};

use super::names::{self, AccountBytes};
use super::record;
use crate::database::{RawRecords, Transaction, range_of_prefix};
use crate::error::StoreError;

/// The marks an account is compared with: its watermark and the floor of the set, each `None`
/// when it was never set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marks {
    account: Option<u64>,
    floor: Option<u64>,
}

impl Marks {
    /// The watermark of the account, in unix milliseconds.
    #[must_use]
    pub const fn account(&self) -> Option<u64> {
        self.account
    }

    /// The floor of the set, in unix milliseconds.
    #[must_use]
    pub const fn floor(&self) -> Option<u64> {
        self.floor
    }

    /// The larger of the two.
    #[must_use]
    pub fn threshold(&self) -> Option<u64> {
        threshold(self.account, self.floor)
    }
}

/// What the sweep decided about the watermarks, from one listing.
pub(super) struct Plan {
    /// The floor after the folds, `None` when it stays unset.
    pub(super) floor_ms: Option<u64>,
    /// The accounts whose watermark the floor covers, to be deleted in chunks.
    pub(super) prune: Vec<AccountBytes>,
}

/// What a count record holds.
enum Stored {
    Missing,
    Count(usize),
    Damaged,
}

/// The watermark of `account` and the floor, two point reads.
///
/// # Errors
/// [`crate::error::SeenMessageError::SeenMessageMalformed`] for a record that is not exactly what
/// this module writes; never "no mark".
pub(super) fn marks_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<Marks, StoreError> {
    Ok(Marks {
        account: read_mark(transaction, &names::watermark_name(account))?,
        floor: read_mark(transaction, names::FLOOR_NAME)?,
    })
}

/// The mark at `name`, `None` when there is no record.
fn read_mark(transaction: &Transaction<'_>, name: &str) -> Result<Option<u64>, StoreError> {
    RawRecords::get(transaction, name)?
        .map(|value| record::decode_mark(&value))
        .transpose()
}

/// Raises the watermark of `account` to `sender_time_ms`, the sender time of an entry a cap gave
/// up, unless the threshold of the account already covers it.
pub(super) fn raise_account_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    sender_time_ms: u64,
) -> Result<(), StoreError> {
    let marks = marks_in(transaction, account)?;
    let Some(value) = raised(marks.threshold(), sender_time_ms) else {
        return Ok(());
    };
    let name = names::watermark_name(account);
    if marks.account.is_some() {
        return put_mark(transaction, &name, value);
    }
    add_in(transaction, &name, value)
}

/// Raises the floor to `sender_time_ms`, the sender time of an entry that expired or of a watermark
/// that was folded, when that is above it. Returns the floor that holds after.
pub(super) fn raise_floor_in(
    transaction: &Transaction<'_>,
    sender_time_ms: u64,
) -> Result<Option<u64>, StoreError> {
    let floor = read_mark(transaction, names::FLOOR_NAME)?;
    match raised(floor, sender_time_ms) {
        Some(value) => {
            put_mark(transaction, names::FLOOR_NAME, value)?;
            Ok(Some(value))
        }
        None => Ok(floor),
    }
}

/// Writes the mark at `name`.
fn put_mark(transaction: &Transaction<'_>, name: &str, value: u64) -> Result<(), StoreError> {
    RawRecords::put(transaction, name, &record::encode_mark(value)?)
}

/// Adds the watermark `value` at `name` for an account that has none. A full set of watermarks
/// first folds its smallest ones into the floor, and the new one is written only when the floor
/// that results does not cover it.
fn add_in(transaction: &Transaction<'_>, name: &str, value: u64) -> Result<(), StoreError> {
    let mut held = count_in(transaction)?;
    if held >= WATERMARK_CAP {
        let (floor, remaining) = fold_in(transaction)?;
        if raised(floor, value).is_none() {
            return Ok(());
        }
        held = remaining;
    }
    put_mark(transaction, name, value)?;
    write_count(transaction, held + 1)
}

/// Folds the smallest watermarks into the floor and deletes them: one range read of the set of
/// watermarks. Returns the floor after and how many watermarks remain.
fn fold_in(transaction: &Transaction<'_>) -> Result<(Option<u64>, usize), StoreError> {
    let (marks, damaged) = read_marks_in(transaction)?;
    let keyed: Vec<(u64, AccountBytes)> = marks
        .into_iter()
        .map(|(account, time)| (time, account))
        .collect();
    let victims = fold_victims(&keyed);
    let floor = match victims.iter().map(|&index| keyed[index].0).max() {
        Some(top) => raise_floor_in(transaction, top)?,
        None => read_mark(transaction, names::FLOOR_NAME)?,
    };
    for &index in &victims {
        RawRecords::delete(transaction, &names::watermark_name(&keyed[index].1))?;
    }
    let remaining = keyed.len() - victims.len() + damaged;
    write_count(transaction, remaining)?;
    Ok((floor, remaining))
}

/// Every watermark of the set as (account, time), in name order, and how many more rows hold a
/// value that does not read back: those stay where they are (a mark is never deleted for being
/// damaged) and count as watermarks. A row whose name is none that this module writes is deleted;
/// no point read ever reaches it.
fn read_marks_in(
    transaction: &Transaction<'_>,
) -> Result<(Vec<(AccountBytes, u64)>, usize), StoreError> {
    let (first, end) = range_of_prefix(names::WATERMARK_PREFIX);
    let mut marks = Vec::new();
    let mut damaged = 0;
    for (name, value) in RawRecords::read_name_range(transaction, &first, &end)? {
        match (names::parse_watermark(&name), record::decode_mark(&value)) {
            (Some(account), Ok(time)) => marks.push((account, time)),
            (Some(_), Err(_)) => damaged += 1,
            (None, _) => {
                RawRecords::delete(transaction, &name)?;
            }
        }
    }
    Ok((marks, damaged))
}

/// The count record, as stored.
fn stored_count(transaction: &Transaction<'_>) -> Result<Stored, StoreError> {
    Ok(
        match RawRecords::get(transaction, names::MARK_COUNT_NAME)? {
            None => Stored::Missing,
            Some(value) => record::decode_mark_count(&value).map_or(Stored::Damaged, Stored::Count),
        },
    )
}

/// How many watermarks the set holds: the count record, or the rows when it is missing or damaged.
fn count_in(transaction: &Transaction<'_>) -> Result<usize, StoreError> {
    match stored_count(transaction)? {
        Stored::Count(count) => Ok(count),
        Stored::Missing | Stored::Damaged => rebuild_count_in(transaction),
    }
}

/// Rewrites the count from the rows and returns it.
fn rebuild_count_in(transaction: &Transaction<'_>) -> Result<usize, StoreError> {
    let (marks, damaged) = read_marks_in(transaction)?;
    let count = (marks.len() + damaged).min(WATERMARK_CAP);
    write_count(transaction, count)?;
    Ok(count)
}

/// Writes the count; 0 is no record.
fn write_count(transaction: &Transaction<'_>, count: usize) -> Result<(), StoreError> {
    if count == 0 {
        RawRecords::delete(transaction, names::MARK_COUNT_NAME)?;
        Ok(())
    } else {
        RawRecords::put(
            transaction,
            names::MARK_COUNT_NAME,
            &record::encode_mark_count(count)?,
        )
    }
}

/// Takes `removed` watermarks off the count after rows were deleted in this transaction; a count
/// that cannot be read or is below what is taken off is rebuilt from the rows.
fn forget_in(transaction: &Transaction<'_>, removed: usize) -> Result<(), StoreError> {
    if removed == 0 {
        return Ok(());
    }
    match stored_count(transaction)? {
        Stored::Count(count) if count >= removed => write_count(transaction, count - removed),
        Stored::Count(_) | Stored::Missing | Stored::Damaged => {
            rebuild_count_in(transaction).map(drop)
        }
    }
}

/// The end of the second `seconds` (unix seconds): the latest millisecond the clock that read
/// `seconds` can have stood at, so a mark repaired from it is not below the true bound.
pub(super) const fn end_of_second_ms(seconds: u64) -> u64 {
    seconds.saturating_mul(1_000).saturating_add(999)
}

/// Raises the floor to the repaired mark of `now_ms` when `lost` is not 0: a range read deleted
/// that many malformed entries, each of which may have held the id of a text that was shown, and
/// nothing can say which copies it would have covered.
pub(super) fn lost_in(
    transaction: &Transaction<'_>,
    lost: usize,
    now_ms: u64,
) -> Result<(), StoreError> {
    if lost > 0 {
        raise_floor_in(transaction, repaired_mark(now_ms))?;
    }
    Ok(())
}

/// The first step of a sweep: a floor or a watermark that does not read back is written again as
/// the repaired mark of `now_ms`, never deleted, so the records the sweep reads next are all
/// readable. A row whose name is none that this module writes is deleted.
pub(super) fn repair_in(transaction: &Transaction<'_>, now_ms: u64) -> Result<(), StoreError> {
    let repaired = record::encode_mark(repaired_mark(now_ms))?;
    if let Some(value) = RawRecords::get(transaction, names::FLOOR_NAME)?
        && record::decode_mark(&value).is_err()
    {
        RawRecords::put(transaction, names::FLOOR_NAME, &repaired)?;
    }
    let (first, end) = range_of_prefix(names::WATERMARK_PREFIX);
    for (name, value) in RawRecords::read_name_range(transaction, &first, &end)? {
        if names::parse_watermark(&name).is_none() {
            RawRecords::delete(transaction, &name)?;
        } else if record::decode_mark(&value).is_err() {
            RawRecords::put(transaction, &name, &repaired)?;
        }
    }
    Ok(())
}

/// Lists what the sweep does to the watermarks at `now_ms`: the floor after folding every
/// watermark of the age of an entry, and the watermarks that floor covers. The count is written
/// from the rows when it is not what they say. A floor or a watermark that does not read back is
/// the error of the point read: [`repair_in`] runs before this.
pub(super) fn plan_in(transaction: &Transaction<'_>, now_ms: u64) -> Result<Plan, StoreError> {
    let floor = read_mark(transaction, names::FLOOR_NAME)?;
    let (mut marks, damaged) = read_marks_in(transaction)?;
    marks.truncate(WATERMARK_CAP);
    let floor_ms = marks
        .iter()
        .filter(|&&(_, time)| is_foldable(time, now_ms))
        .map(|&(_, time)| Some(time))
        .fold(floor, Option::max);
    let held = (marks.len() + damaged).min(WATERMARK_CAP);
    if !matches!(stored_count(transaction)?, Stored::Count(count) if count == held) {
        write_count(transaction, held)?;
    }
    let prune = marks
        .iter()
        .filter(|&&(_, time)| floor_ms.is_some_and(|floor| time <= floor))
        .map(|&(account, _)| account)
        .collect();
    Ok(Plan { floor_ms, prune })
}

/// Raises the floor to the one the plan decided and deletes the watermarks of `chunk` that it
/// covers, each read again so one that was raised since the listing stays. A value that does not
/// read back stays: it is no watermark to compare, and none is deleted for being damaged. Returns
/// how many were deleted.
pub(super) fn apply_chunk_in(
    transaction: &Transaction<'_>,
    chunk: &[AccountBytes],
    floor_ms: Option<u64>,
) -> Result<usize, StoreError> {
    let floor = match floor_ms {
        Some(time) => raise_floor_in(transaction, time)?,
        None => read_mark(transaction, names::FLOOR_NAME)?,
    };
    let mut removed = 0;
    for account in chunk {
        let name = names::watermark_name(account);
        let Some(value) = RawRecords::get(transaction, &name)? else {
            continue;
        };
        let covered =
            record::decode_mark(&value).is_ok_and(|time| floor.is_some_and(|floor| time <= floor));
        if covered {
            RawRecords::delete(transaction, &name)?;
            removed += 1;
        }
    }
    forget_in(transaction, removed)?;
    Ok(removed)
}

#[cfg(test)]
mod tests;
