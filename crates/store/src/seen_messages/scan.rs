// SPDX-License-Identifier: AGPL-3.0-only
//! The range reader of the seen message ids: the rows of a range that are exactly what the writer
//! writes, and the deletion of the ones that are not (ADR 0021 section 2.6.2, "Seen message ids
//! (receiver)"). The callers are the owed listing, the eviction, the sweep and the rebuild of the
//! counts; each one decides what a deleted row costs the set. The end of the use of a network reads
//! its owed rows and deletes none.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_core::outbox::MessageId;

use super::{
    OwedAck,
    names::{self, AccountBytes, Form},
    record,
};
use crate::database::{RawRecords, Transaction, range_of_prefix};
use crate::error::StoreError;

/// One row of a range read that passed both checks: its name is the one computed from its account
/// and id, and its value is what the writer writes.
pub(super) struct Row {
    pub(super) form: Form,
    pub(super) account: AccountBytes,
    pub(super) id: MessageId,
    pub(super) times: record::Times,
    /// The owed entry, for a row of the owed form.
    pub(super) owed: Option<OwedAck>,
}

/// The rows of a range read, how many rows it deleted, and how many of those were malformed: a
/// malformed row may have been an entry of an id that was shown, the others (the shown row of an
/// entry that is in both forms) lose nothing.
pub(super) struct Scanned {
    pub(super) rows: Vec<Row>,
    pub(super) removed: usize,
    pub(super) lost: usize,
}

/// Reads the rows of `form` with `first <= name < end` and deletes the ones that are not exactly
/// what this module writes (a name or a value), in the caller's transaction. The caller bounds the
/// range by an account prefix or by the caps of the set.
pub(super) fn scan_in(
    transaction: &Transaction<'_>,
    form: Form,
    first: &str,
    end: &str,
) -> Result<Scanned, StoreError> {
    let mut rows = Vec::new();
    let mut removed = 0;
    for (name, value) in RawRecords::read_name_range(transaction, first, end)? {
        if let Some(row) = read_row(form, &name, &value) {
            rows.push(row);
        } else {
            RawRecords::delete(transaction, &name)?;
            removed += 1;
        }
    }
    Ok(Scanned {
        rows,
        removed,
        lost: removed,
    })
}

/// The owed rows of every account whose acknowledgement goes out in `network`. A row that does not
/// read back has no network: it is neither returned nor deleted.
pub(super) fn owed_of_network_in(
    transaction: &Transaction<'_>,
    network: &[u8],
) -> Result<Vec<Row>, StoreError> {
    let (first, end) = range_of_prefix(names::OWED_PREFIX);
    let rows = RawRecords::read_name_range(transaction, &first, &end)?;
    Ok(rows
        .iter()
        .filter_map(|(name, value)| read_row(Form::Owed, name, value))
        .filter(|row| {
            row.owed
                .as_ref()
                .is_some_and(|owed| owed.network() == network)
        })
        .collect())
}

/// The rows of both forms inside the range that `bounds` gives for each form, shown rows first, and
/// how many rows it deleted: the malformed ones as in [`scan_in`], and the shown row of an entry
/// that is in both forms (the owed row stays: it can still send its acknowledgement).
pub(super) fn scan_forms_in(
    transaction: &Transaction<'_>,
    bounds: impl Fn(Form) -> (String, String),
) -> Result<Scanned, StoreError> {
    let mut removed = 0;
    let mut shown = Vec::new();
    let mut owed = Vec::new();
    for (form, rows) in [(Form::Shown, &mut shown), (Form::Owed, &mut owed)] {
        let (first, end) = bounds(form);
        let scanned = scan_in(transaction, form, &first, &end)?;
        removed += scanned.removed;
        rows.extend(scanned.rows);
    }
    let lost = removed;
    let owed_entries: BTreeSet<(AccountBytes, MessageId)> =
        owed.iter().map(|row| (row.account, row.id)).collect();
    let (twins, mut rows): (Vec<Row>, Vec<Row>) = shown
        .into_iter()
        .partition(|row| owed_entries.contains(&(row.account, row.id)));
    for twin in &twins {
        RawRecords::delete(
            transaction,
            &names::entry_name(Form::Shown, &twin.account, &twin.id),
        )?;
    }
    removed += twins.len();
    rows.extend(owed);
    Ok(Scanned {
        rows,
        removed,
        lost,
    })
}

/// The row a name and a value are, or `None` when either is not what this module writes.
fn read_row(form: Form, name: &str, value: &[u8]) -> Option<Row> {
    let (account, id) = names::parse_entry(form, name)?;
    match form {
        Form::Shown => record::decode_shown(value).ok().map(|times| Row {
            form,
            account,
            id,
            times,
            owed: None,
        }),
        Form::Owed => record::decode_owed(value).ok().map(|owed| Row {
            form,
            account,
            id,
            times: owed.times(),
            owed: Some(owed),
        }),
    }
}

/// How many entries each account of `rows` holds, in account order.
pub(super) fn counted(rows: &[Row]) -> BTreeMap<AccountBytes, usize> {
    let mut counts = BTreeMap::new();
    for row in rows {
        *counts.entry(row.account).or_insert(0) += 1;
    }
    counts
}
