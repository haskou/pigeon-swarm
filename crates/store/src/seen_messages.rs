// SPDX-License-Identifier: AGPL-3.0-only
//! The ids of the messages this device showed, per sender account (ADR 0021 section 2.6.2, "Seen
//! message ids (receiver)"): one record family in the profile store, so a payload that arrives
//! twice (a late replica, a re-sealed copy) is shown once. Every entry is the pair (sender
//! account, message id); the same id from another account is another entry.
//!
//! Records, under the prefix `seen-message.` that the generic writers and deleters refuse
//! (`RESERVED_PREFIX`), in the formats of `record.rs` (names in `names.rs`):
//!
//! - `seen-message.v1.s.<account>.<id>`, 17 bytes: shown, first-seen and sender time;
//! - `seen-message.v1.o.<account>.<id>`, 50 bytes: shown, and an acknowledgement of the copy is
//!   owed to the sender device the copy came from;
//! - `seen-message.v1.n.<account>`, 3 bytes: how many entries the account holds;
//! - `seen-message.v1.total`, 5 bytes: how many entries the set holds;
//! - `seen-message.v1.w.<account>`, 9 bytes: the eviction watermark of the account;
//! - `seen-message.v1.g`, 9 bytes: the floor of the set;
//! - `seen-message.v1.wn`, 5 bytes: how many watermarks the set holds (`watermark.rs`).
//!
//! One (account, id) is in one form. [`lookup_in`] reads both and a value that is not exactly what
//! this module writes, or an entry in both forms, is [`crate::error::SeenMessageError::SeenMessageMalformed`]:
//! never "not seen". A range read that meets a malformed entry deletes it and raises the floor to
//! the repaired mark in the same transaction: the id it held may have been shown (`watermark.rs`).
//! The counts are derived:
//! a missing, malformed or inconsistent count is rebuilt from the rows in the same transaction
//! (`counters.rs`), never an error. The caps and the order in which a full set gives entries up are
//! the rules of `pigeon_core::seen_messages`; their transactions are `evict.rs`, the expiry sweep
//! is `sweep.rs`. An entry that a cap or the expiry gives up raises a watermark or the floor in the
//! same transaction (`watermark.rs`), and an insert whose sender time those marks cover is not
//! made. The store knows no "accepted correspondent": the caller decides the form.

mod counters;
mod evict;
mod names;
mod record;
mod sweep;
mod watermark;

use std::collections::{BTreeMap, BTreeSet};

use pigeon_core::outbox::MessageId;
use pigeon_core::seen_messages::{SeenForm, watermark::check_above_threshold};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN;

pub use self::sweep::{SweepReport, sweep};
pub use self::watermark::Marks;
use self::{
    names::{AccountBytes, Form},
    record::malformed,
};
use crate::database::{RawRecords, Transaction, range_of_prefix};
use crate::error::StoreError;

/// The namespace of the set, closed to the generic writers and deleters: a row planted from
/// outside could make an id read as shown, or hide a payload that was never shown. Only this
/// module writes and removes these names, through `RawRecords`. The comparison is byte-exact.
pub(crate) const RESERVED_PREFIX: &str = "seen-message.";

/// What a shown entry that still owes its acknowledgement remembers: when it was first seen, the
/// sender time of the copy and the sender device the copy came from, as the hash of its key and
/// its id, so the settle sends to that device only while it still holds the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwedAck {
    first_seen: u64,
    sender_time_ms: u64,
    device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
    device_id: DeviceId,
}

impl OwedAck {
    /// An owed acknowledgement of an entry first seen at `first_seen` (unix seconds) whose copy
    /// carried the sender time `sender_time_ms`, from the device `device_id` that holds the key
    /// of hash `device_key_hash`.
    #[must_use]
    pub const fn new(
        first_seen: u64,
        sender_time_ms: u64,
        device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
        device_id: DeviceId,
    ) -> Self {
        Self {
            first_seen,
            sender_time_ms,
            device_key_hash,
            device_id,
        }
    }

    /// The unix seconds the entry was first seen at.
    #[must_use]
    pub const fn first_seen(&self) -> u64 {
        self.first_seen
    }

    /// The sender time of the copy, in unix milliseconds.
    #[must_use]
    pub const fn sender_time_ms(&self) -> u64 {
        self.sender_time_ms
    }

    /// The hash of the device key of the sender device the copy came from.
    #[must_use]
    pub const fn device_key_hash(&self) -> &[u8; DEVICE_ADDRESS_HASH_LEN] {
        &self.device_key_hash
    }

    /// The device id of the sender device the copy came from.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }
}

/// What the set holds for one (account, id).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two forms of an entry; a caller decides what each one means"
)]
pub enum Seen {
    /// Shown; nothing is owed to the sender for it.
    Shown {
        /// The unix seconds the entry was first seen at.
        first_seen: u64,
        /// The sender time of the copy, in unix milliseconds.
        sender_time_ms: u64,
    },
    /// Shown; an acknowledgement of the copy is still owed.
    Owed(OwedAck),
}

impl Seen {
    /// The form of the entry, for the rules of `pigeon_core::seen_messages`.
    #[must_use]
    pub const fn form(&self) -> SeenForm {
        match self {
            Self::Shown { .. } => SeenForm::Shown,
            Self::Owed(_) => SeenForm::Owed,
        }
    }

    /// The unix seconds the entry was first seen at.
    #[must_use]
    pub const fn first_seen(&self) -> u64 {
        match self {
            Self::Shown { first_seen, .. } => *first_seen,
            Self::Owed(owed) => owed.first_seen(),
        }
    }

    /// The sender time of the copy the entry was made for, in unix milliseconds.
    #[must_use]
    pub const fn sender_time_ms(&self) -> u64 {
        match self {
            Self::Shown { sender_time_ms, .. } => *sender_time_ms,
            Self::Owed(owed) => owed.sender_time_ms(),
        }
    }
}

/// What an insert of an entry came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three ways an insert ends; a caller decides what each one means"
)]
pub enum Insert {
    /// The entry was written.
    Added,
    /// The id was in the set already, in either form: nothing was written.
    Present,
    /// The id is not in the set and its sender time is at or below the threshold of its account:
    /// nothing was written, and the copy is a duplicate of one the set gave up.
    AtOrBelowWatermark,
}

/// The name of the shown record of (`account`, `id`), for the tests that plant or inspect a row;
/// [`Database::put`](crate::database::Database::put) refuses it.
#[must_use]
pub fn shown_row_name(account: &AccountId, id: &MessageId) -> String {
    names::entry_name(Form::Shown, account.as_bytes(), id)
}

/// The name of the owed record of (`account`, `id`), as [`shown_row_name`].
#[must_use]
pub fn owed_row_name(account: &AccountId, id: &MessageId) -> String {
    names::entry_name(Form::Owed, account.as_bytes(), id)
}

/// The name of the watermark record of `account`, as [`shown_row_name`].
#[must_use]
pub fn watermark_row_name(account: &AccountId) -> String {
    names::watermark_name(account.as_bytes())
}

/// The name of the floor record, as [`shown_row_name`].
#[must_use]
pub fn floor_row_name() -> &'static str {
    names::FLOOR_NAME
}

/// The name of the record that counts the watermarks, as [`shown_row_name`].
#[must_use]
pub fn watermark_count_row_name() -> &'static str {
    names::MARK_COUNT_NAME
}

/// The watermark of `account` and the floor, read inside `transaction`: two point reads, for the
/// verdict of `pigeon_core::seen_messages::watermark` on a copy whose id is not in the set.
///
/// # Errors
///
/// [`crate::error::SeenMessageError::SeenMessageMalformed`] for a record that is not exactly what
/// this module writes: never "no mark", so the transaction rolls back.
pub fn marks_in(transaction: &Transaction<'_>, account: &AccountId) -> Result<Marks, StoreError> {
    watermark::marks_in(transaction, account.as_bytes())
}

/// What the set holds for (`account`, `id`), read inside `transaction`: the shown and the owed
/// record are both read, so an entry in both forms is found.
///
/// # Errors
///
/// [`crate::error::SeenMessageError::SeenMessageMalformed`] for a record that is not exactly what this module
/// writes or an entry in both forms; [`StoreError::BackendFault`] and the authentication errors
/// of a row read. The transaction decides what an error means; this is never "not seen".
pub fn lookup_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    id: &MessageId,
) -> Result<Option<Seen>, StoreError> {
    lookup_bytes(transaction, account.as_bytes(), id)
}

/// [`lookup_in`] over the account bytes of a name.
fn lookup_bytes(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    id: &MessageId,
) -> Result<Option<Seen>, StoreError> {
    let shown = RawRecords::get(transaction, &names::entry_name(Form::Shown, account, id))?;
    let owed = RawRecords::get(transaction, &names::entry_name(Form::Owed, account, id))?;
    match (shown, owed) {
        (None, None) => Ok(None),
        (Some(value), None) => {
            let times = record::decode_shown(&value)?;
            Ok(Some(Seen::Shown {
                first_seen: times.first_seen,
                sender_time_ms: times.sender_time_ms,
            }))
        }
        (None, Some(value)) => Ok(Some(Seen::Owed(record::decode_owed(&value)?))),
        (Some(_), Some(_)) => Err(malformed()),
    }
}

/// Adds the shown entry (`account`, `id`) first seen at `first_seen` (unix seconds) whose copy
/// carried the sender time `sender_time_ms`, in the caller's transaction: put-if-absent, so
/// [`Insert::Present`] says the id was already in the set (in either form) and nothing was
/// written, and [`Insert::AtOrBelowWatermark`] that the marks of the account cover the sender
/// time of an id the set does not hold. A full set gives an entry up first (`evict.rs`); a cap
/// never refuses an insert.
///
/// # Errors
///
/// As [`lookup_in`]; the same for a watermark or a floor that is not exactly what this module
/// writes.
pub fn insert_shown_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    id: &MessageId,
    first_seen: u64,
    sender_time_ms: u64,
) -> Result<Insert, StoreError> {
    let value = record::encode_shown(record::Times {
        first_seen,
        sender_time_ms,
    });
    insert_in(
        transaction,
        account.as_bytes(),
        id,
        Form::Shown,
        (&value, sender_time_ms),
        watermark::end_of_second_ms(first_seen),
    )
}

/// Adds the owed entry (`account`, `id`), as [`insert_shown_in`].
///
/// # Errors
///
/// As [`lookup_in`].
pub fn insert_owed_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    id: &MessageId,
    owed: &OwedAck,
) -> Result<Insert, StoreError> {
    let value = record::encode_owed(owed);
    insert_in(
        transaction,
        account.as_bytes(),
        id,
        Form::Owed,
        (&value, owed.sender_time_ms()),
        watermark::end_of_second_ms(owed.first_seen()),
    )
}

/// The one insert: absent in both forms, the marks of the account below the sender time, room made
/// under both caps, the record written and the counts moved up, all in `transaction`; `now_ms` is
/// the end of the second the entry was first seen in, the clock of a repair. The marks
/// are read again here although the receive path read them before: an eviction of another
/// handle may have raised them between the two transactions.
fn insert_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    id: &MessageId,
    form: Form,
    (value, sender_time_ms): (&[u8], u64),
    now_ms: u64,
) -> Result<Insert, StoreError> {
    if lookup_bytes(transaction, account, id)?.is_some() {
        return Ok(Insert::Present);
    }
    let marks = watermark::marks_in(transaction, account)?;
    if check_above_threshold(sender_time_ms, marks.account(), marks.floor()).is_err() {
        return Ok(Insert::AtOrBelowWatermark);
    }
    let counts = evict::make_room_in(transaction, account, now_ms)?;
    let name = names::entry_name(form, account, id);
    if !RawRecords::put_if_absent(transaction, &name, value)? {
        return Ok(Insert::Present);
    }
    counters::write_in(transaction, account, counts.grown())?;
    Ok(Insert::Added)
}

/// Turns the owed entry (`account`, `id`) into a shown one with the same times: the
/// acknowledgement was queued, or no longer has anyone to go to. `false` when there is no owed
/// entry. The counts do not change.
///
/// # Errors
///
/// As [`lookup_in`].
pub fn settle_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    id: &MessageId,
) -> Result<bool, StoreError> {
    let account = account.as_bytes();
    let Some(Seen::Owed(owed)) = lookup_bytes(transaction, account, id)? else {
        return Ok(false);
    };
    let times = record::Times {
        first_seen: owed.first_seen(),
        sender_time_ms: owed.sender_time_ms(),
    };
    swap_form(
        transaction,
        account,
        id,
        (Form::Owed, Form::Shown),
        &record::encode_shown(times),
    )?;
    Ok(true)
}

/// Turns the shown entry (`account`, `id`) into an owed one with the same times, to be
/// acknowledged to the device (`device_key_hash`, `device_id`). `false` when there is no shown
/// entry. The counts do not change.
///
/// # Errors
///
/// As [`lookup_in`].
pub fn owe_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    id: &MessageId,
    device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
    device_id: DeviceId,
) -> Result<bool, StoreError> {
    let account = account.as_bytes();
    let Some(Seen::Shown {
        first_seen,
        sender_time_ms,
    }) = lookup_bytes(transaction, account, id)?
    else {
        return Ok(false);
    };
    let owed = OwedAck::new(first_seen, sender_time_ms, device_key_hash, device_id);
    swap_form(
        transaction,
        account,
        id,
        (Form::Shown, Form::Owed),
        &record::encode_owed(&owed),
    )?;
    Ok(true)
}

/// Replaces the record of (`account`, `id`) in the form `from` by `value` in the form `to`.
fn swap_form(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    id: &MessageId,
    (from, to): (Form, Form),
    value: &[u8],
) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &names::entry_name(from, account, id))?;
    RawRecords::put(transaction, &names::entry_name(to, account, id), value)
}

/// The owed entries of `account`, in name order: the ids whose acknowledgement is still due and
/// what each remembers of the device. At most one account's cap of rows is read; a malformed entry
/// the range meets is deleted, and the floor is raised to the repaired mark of `now_ms` (unix
/// milliseconds, the clock of the caller): the id it held may have been shown.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row read, and as [`lookup_in`]
/// for a floor that is not exactly what this module writes.
pub fn owed_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    now_ms: u64,
) -> Result<Vec<(MessageId, OwedAck)>, StoreError> {
    let account = account.as_bytes();
    let (first, end) = range_of_prefix(&names::account_prefix(Form::Owed, account));
    let scanned = scan_in(transaction, Form::Owed, &first, &end)?;
    watermark::lost_in(transaction, scanned.lost, now_ms)?;
    counters::forget_in(transaction, &[(*account, scanned.removed)], now_ms)?;
    Ok(scanned
        .rows
        .into_iter()
        .filter_map(|row| row.owed.map(|owed| (row.id, owed)))
        .collect())
}

/// One row of a range read that passed both checks: its name is the one computed from its account
/// and id, and its value is what the writer writes.
struct Row {
    form: Form,
    account: AccountBytes,
    id: MessageId,
    times: record::Times,
    /// The owed entry, for a row of the owed form.
    owed: Option<OwedAck>,
}

/// The rows of a range read, how many rows it deleted, and how many of those were malformed: a
/// malformed row may have been an entry of an id that was shown, the others (the shown row of an
/// entry that is in both forms) lose nothing.
struct Scanned {
    rows: Vec<Row>,
    removed: usize,
    lost: usize,
}

/// Reads the rows of `form` with `first <= name < end` and deletes the ones that are not exactly
/// what this module writes (a name or a value), in the caller's transaction. The caller bounds the
/// range by an account prefix or by the caps of the set.
fn scan_in(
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

/// The rows of both forms inside the range that `bounds` gives for each form, shown rows first, and
/// how many rows it deleted: the malformed ones as in [`scan_in`], and the shown row of an entry
/// that is in both forms (the owed row stays: it can still send its acknowledgement).
fn scan_forms_in(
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
            times: record::Times {
                first_seen: owed.first_seen(),
                sender_time_ms: owed.sender_time_ms(),
            },
            owed: Some(owed),
        }),
    }
}

/// How many entries each account of `rows` holds, in account order.
fn counted(rows: &[Row]) -> BTreeMap<AccountBytes, usize> {
    let mut counts = BTreeMap::new();
    for row in rows {
        *counts.entry(row.account).or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod tests;
