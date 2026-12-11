// SPDX-License-Identifier: AGPL-3.0-only
//! The two counts of the set: how many entries one account holds and how many the whole set holds,
//! kept so that an insert reads two records and never ranges over the rows to know whether a cap
//! is reached.
//!
//! The counts are derived from the rows, so they are never a reason to refuse anything: one that
//! is missing while its rows exist, malformed, above its cap or above the total is rebuilt from the
//! rows in the same transaction ([`rebuild_in`]), which also deletes any row that is not exactly
//! what this module writes. A set that holds more rows than a cap (only a defect makes one) is
//! counted at the cap.

use std::collections::BTreeMap;

use pigeon_core::seen_messages::{PER_SENDER_CAP, TOTAL_CAP};

use super::names::{self, AccountBytes, Form};
use super::{
    record,
    scan::{counted, scan_forms_in},
    watermark,
};
use crate::database::{RawRecords, Transaction, range_of_prefix};
use crate::error::StoreError;

/// How many entries one account holds and how many the set holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) sender: usize,
    pub(super) total: usize,
}

impl Counts {
    /// The counts after one more entry of the account.
    pub(super) const fn grown(self) -> Self {
        Self {
            sender: self.sender + 1,
            total: self.total + 1,
        }
    }

    /// Whether the account holds as many entries as one account may.
    pub(super) const fn sender_full(&self) -> bool {
        self.sender >= PER_SENDER_CAP
    }

    /// Whether the set holds as many entries as it may.
    pub(super) const fn total_full(&self) -> bool {
        self.total >= TOTAL_CAP
    }
}

/// What a count record holds.
enum Stored {
    /// There is no record.
    Missing,
    /// A count the reader accepts.
    Count(usize),
    /// A record the reader refuses.
    Damaged,
}

/// The count record `name`, read with `decode`.
fn stored(
    transaction: &Transaction<'_>,
    name: &str,
    decode: fn(&[u8]) -> Result<usize, StoreError>,
) -> Result<Stored, StoreError> {
    Ok(match RawRecords::get(transaction, name)? {
        None => Stored::Missing,
        Some(value) => decode(&value).map_or(Stored::Damaged, Stored::Count),
    })
}

/// The count record of `account` and of the set, as stored.
fn stored_pair(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<(Stored, Stored), StoreError> {
    Ok((
        stored(
            transaction,
            &names::counter_name(account),
            record::decode_count,
        )?,
        stored(transaction, names::TOTAL_NAME, record::decode_total)?,
    ))
}

/// The counts of `account` and of the set: the two records when they are consistent, else the
/// counts the rows give after they were rebuilt. One point read each when they are consistent.
pub(super) fn read_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    now_ms: u64,
) -> Result<Counts, StoreError> {
    match stored_pair(transaction, account)? {
        (Stored::Count(sender), Stored::Count(total)) if sender <= total => {
            Ok(Counts { sender, total })
        }
        (Stored::Missing, Stored::Count(total)) if holds_no_row(transaction, account)? => {
            Ok(Counts { sender: 0, total })
        }
        _ => {
            rebuild_in(transaction, now_ms)?;
            rebuilt_counts(transaction, account)
        }
    }
}

/// The counts a rebuild just wrote: a missing record is a count of 0.
fn rebuilt_counts(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<Counts, StoreError> {
    let (sender, total) = stored_pair(transaction, account)?;
    Ok(Counts {
        sender: held(&sender),
        total: held(&total),
    })
}

/// The count a stored record stands for; a record that is not a count is 0.
const fn held(stored: &Stored) -> usize {
    match stored {
        Stored::Count(count) => *count,
        Stored::Missing | Stored::Damaged => 0,
    }
}

/// Whether `account` holds no row in either form, from names alone.
fn holds_no_row(transaction: &Transaction<'_>, account: &AccountBytes) -> Result<bool, StoreError> {
    for form in [Form::Shown, Form::Owed] {
        let prefix = names::account_prefix(form, account);
        if !RawRecords::names_with_prefix(transaction, &prefix)?.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Writes the counts of `account` and of the set; a count of 0 is no record.
pub(super) fn write_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    counts: Counts,
) -> Result<(), StoreError> {
    write_count(transaction, &names::counter_name(account), counts.sender)?;
    write_total(transaction, counts.total)
}

/// Writes the count of one account at `name`; 0 is no record.
fn write_count(transaction: &Transaction<'_>, name: &str, count: usize) -> Result<(), StoreError> {
    if count == 0 {
        RawRecords::delete(transaction, name)?;
        Ok(())
    } else {
        RawRecords::put(transaction, name, &record::encode_count(count)?)
    }
}

/// Writes the count of the set; 0 is no record.
fn write_total(transaction: &Transaction<'_>, total: usize) -> Result<(), StoreError> {
    if total == 0 {
        RawRecords::delete(transaction, names::TOTAL_NAME)?;
        Ok(())
    } else {
        RawRecords::put(
            transaction,
            names::TOTAL_NAME,
            &record::encode_total(total)?,
        )
    }
}

/// Takes `removed` entries off the counts of each account listed and off the count of the set,
/// after rows were deleted in this transaction. A count that cannot be read or is below what is
/// taken off is rebuilt from the rows, which already lack the deleted ones.
pub(super) fn forget_in(
    transaction: &Transaction<'_>,
    removed: &[(AccountBytes, usize)],
    now_ms: u64,
) -> Result<(), StoreError> {
    let removed: Vec<&(AccountBytes, usize)> =
        removed.iter().filter(|(_, count)| *count > 0).collect();
    if removed.is_empty() {
        return Ok(());
    }
    let mut taken_off = 0;
    for (account, count) in removed {
        let name = names::counter_name(account);
        match stored(transaction, &name, record::decode_count)? {
            Stored::Count(held) if held >= *count => {
                write_count(transaction, &name, held - count)?;
                taken_off += count;
            }
            Stored::Count(_) | Stored::Damaged | Stored::Missing => {
                return rebuild_in(transaction, now_ms);
            }
        }
    }
    match stored(transaction, names::TOTAL_NAME, record::decode_total)? {
        Stored::Count(total) if total >= taken_off => write_total(transaction, total - taken_off),
        Stored::Count(_) | Stored::Damaged | Stored::Missing => rebuild_in(transaction, now_ms),
    }
}

/// Rebuilds every count from the rows: the counts are deleted, every row is read (a row that is
/// not exactly what this module writes is deleted) and the counts are written again from what is
/// left. A row that was deleted as malformed raises the floor to the repaired mark of `now_ms`:
/// the id it held may have been shown.
pub(super) fn rebuild_in(transaction: &Transaction<'_>, now_ms: u64) -> Result<(), StoreError> {
    let (first, end) = range_of_prefix(names::COUNTER_PREFIX);
    transaction.delete_name_range(&first, &end)?;
    RawRecords::delete(transaction, names::TOTAL_NAME)?;
    let mut per_account: BTreeMap<AccountBytes, usize> = BTreeMap::new();
    let scanned = scan_forms_in(transaction, |form| range_of_prefix(names::prefix_of(form)))?;
    watermark::lost_in(transaction, scanned.lost, now_ms)?;
    for (account, count) in counted(&scanned.rows) {
        *per_account.entry(account).or_insert(0) += count;
    }
    let mut total = 0;
    for (account, count) in per_account {
        let count = count.min(PER_SENDER_CAP);
        RawRecords::put(
            transaction,
            &names::counter_name(&account),
            &record::encode_count(count)?,
        )?;
        total += count;
    }
    write_total(transaction, total.min(TOTAL_CAP))
}

#[cfg(test)]
mod tests;
