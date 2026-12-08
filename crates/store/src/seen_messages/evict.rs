// SPDX-License-Identifier: AGPL-3.0-only
//! Making room for an insert (ADR 0021 section 2.6.2, "Seen message ids (receiver)"): a set that
//! is at a cap gives one entry up in the transaction of the insert, and the insert is never
//! refused (a refused blob would stay in the oldest read window of the intro queue and wedge every
//! request behind it).
//!
//! At the cap of the sender, the sender gives up its oldest shown entry, else its oldest owed one.
//! At the cap of the set, the account that holds the most gives up, in the same order, so no
//! account loses an entry to one that holds fewer. Both orders are the rules of
//! `pigeon_core::seen_messages`; this module reads the rows, asks them and deletes. The entry given
//! up raises the watermark of its account to its sender time in the same transaction
//! (`watermark.rs`), so a later copy of its id is refused.

use pigeon_core::seen_messages::{Candidate, Holding, eviction_pick, fair_share_victim};

use super::counters::{self, Counts};
use super::names::{self, AccountBytes};
use super::{
    record,
    scan::{Row, scan_forms_in},
    watermark,
};
use crate::database::{RawRecords, Transaction, range_of_prefix};
use crate::error::StoreError;

/// The most evictions one insert makes before it goes on without room: one is enough, the others
/// absorb the rebuild of a count that proved wrong.
const MAX_ROUNDS: usize = 3;

/// Gives entries up until neither cap of the set is reached by one more entry of `account`, and
/// returns the counts that hold then. A set that still reads full after [`MAX_ROUNDS`] (a count
/// that no rows back) is not a reason to refuse the insert.
pub(super) fn make_room_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    now_ms: u64,
) -> Result<Counts, StoreError> {
    for _ in 0..MAX_ROUNDS {
        let counts = counters::read_in(transaction, account, now_ms)?;
        if counts.sender_full() {
            give_up_in(transaction, account, now_ms)?;
        } else if counts.total_full() {
            match victim_in(transaction, now_ms)? {
                Some(victim) => give_up_in(transaction, &victim, now_ms)?,
                None => counters::rebuild_in(transaction, now_ms)?,
            }
        } else {
            return Ok(counts);
        }
    }
    counters::read_in(transaction, account, now_ms)
}

/// The rows `account` holds in both forms. A malformed row is deleted and taken off the counts
/// before this returns.
fn held_by_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    now_ms: u64,
) -> Result<Vec<Row>, StoreError> {
    let scanned = scan_forms_in(transaction, |form| {
        range_of_prefix(&names::account_prefix(form, account))
    })?;
    watermark::lost_in(transaction, scanned.lost, now_ms)?;
    counters::forget_in(transaction, &[(*account, scanned.removed)], now_ms)?;
    Ok(scanned.rows)
}

/// Deletes the entry `account` gives up first, raises the watermark of the account to its sender
/// time and takes it off the counts. An account that holds no row, whatever its count says, has
/// its counts rebuilt.
fn give_up_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    now_ms: u64,
) -> Result<(), StoreError> {
    let rows = held_by_in(transaction, account, now_ms)?;
    let candidates: Vec<Candidate<[u8; 16]>> = rows
        .iter()
        .map(|row| Candidate {
            form: row.form,
            first_seen: row.times.first_seen,
            name: *row.id.as_bytes(),
        })
        .collect();
    let Some(picked) = eviction_pick(&candidates).and_then(|index| rows.get(index)) else {
        return counters::rebuild_in(transaction, now_ms);
    };
    let name = names::entry_name(picked.form, account, &picked.id);
    RawRecords::delete(transaction, &name)?;
    watermark::raise_account_in(transaction, account, picked.times.sender_time_ms)?;
    counters::forget_in(transaction, &[(*account, 1)], now_ms)
}

/// The account that gives up when the set is full: the one that holds the most, then the lowest
/// account (the rule of `pigeon_core::seen_messages`), chosen from the counts alone: no row is read.
/// `None` when the counts name no account at all (they were rebuilt, or the set is empty).
fn victim_in(
    transaction: &Transaction<'_>,
    now_ms: u64,
) -> Result<Option<AccountBytes>, StoreError> {
    Ok(fair_share_victim(&holdings_in(transaction, now_ms)?))
}

/// The count of every account that holds an entry, from the counts of the accounts: one range over
/// the count records. A count that is not what this module writes is rebuilt first.
fn holdings_in(
    transaction: &Transaction<'_>,
    now_ms: u64,
) -> Result<Vec<Holding<AccountBytes>>, StoreError> {
    if let Some(holdings) = read_holdings_in(transaction)? {
        return Ok(holdings);
    }
    counters::rebuild_in(transaction, now_ms)?;
    Ok(read_holdings_in(transaction)?.unwrap_or_default())
}

/// The counts of the accounts, `None` when one of them is not what this module writes.
fn read_holdings_in(
    transaction: &Transaction<'_>,
) -> Result<Option<Vec<Holding<AccountBytes>>>, StoreError> {
    let (first, end) = range_of_prefix(names::COUNTER_PREFIX);
    let mut holdings = Vec::new();
    for (name, value) in RawRecords::read_name_range(transaction, &first, &end)? {
        let (Some(account), Ok(count)) =
            (names::parse_counter(&name), record::decode_count(&value))
        else {
            return Ok(None);
        };
        holdings.push(Holding { account, count });
    }
    Ok(Some(holdings))
}

#[cfg(test)]
mod tests;
