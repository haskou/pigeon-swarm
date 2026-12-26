// SPDX-License-Identifier: AGPL-3.0-only
//! Putting copies in the queue and reading them back for the drain.
//!
//! [`enqueue_in`] runs inside the transaction that seals the copy, so the
//! ratchet step and the copy commit together or not at all; it checks the caps
//! of its admission again there, and a refusal rolls the transaction back. An
//! acknowledgement copy takes only the acknowledgement share of the total cap.
//! A text sealed from its pending row ([`Admission::Kept`]) takes the place of that row: it
//! adds no count, and its caps are the awaiting caps and the byte cap.
//! [`check_room`] is the cheap check before the seal: names only, and for a
//! message copy the awaiting caps too. Each copy gets the next sequence of its
//! address, and [`head_of_line`] reads the one with the lowest sequence, never
//! the target from a name. A row that is not the canonical copy of its name is
//! never returned: it is deleted, in a transaction of its own, so it cannot
//! hold cap space for ever.

use std::collections::BTreeSet;

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::{
    attempt::Attempt,
    inbox_read::AckReach,
    settings::OutboxSettings,
    state::{Admission, DeliveryState, TransitionRefused, Trigger, transition},
};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_crypto::session::record::StoredAddressKey;

use super::address_rows::read_address_rows;
use super::copy::QueuedCopy;
use super::held::{Held, held_copy};
use super::names::{
    AWAITING_PREFIX, NameRange, PENDING_PREFIX, QUEUED_PREFIX, awaiting_account_part,
    canonical_queued, pending_account_part, queued_account_part, queued_name,
};
use super::room::{check_acknowledgement_share, check_awaiting, check_bytes, check_counts};
use super::unsent::unsent_names_but;
use crate::contacts;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, OutboxError, StoreError};

/// Refuses when one more copy admitted as `admission` for `address` would pass
/// a count cap: the queued caps, for a message copy the awaiting caps, and for
/// an acknowledgement copy the acknowledgement share of the total cap. The
/// check before the seal: names only, so a refusal spends no ratchet step,
/// bundle fetch or network work. The byte cap is checked inside
/// [`enqueue_in`], where the size of the sealed copy is known.
///
/// # Errors
/// [`OutboxError::OutboxFull`]; [`StoreError::BackendFault`] and the
/// authentication errors of the store.
pub fn check_room(
    database: &Database,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    admission: Admission,
) -> Result<(), StoreError> {
    check_room_but(database, settings, address, admission, None)
}

/// As [`check_room`], for the send of the unsent text `sent`: that text holds no place against the
/// copy, because the commit of the first copy ends it. An id that no unsent text has leaves
/// nothing out.
///
/// # Errors
/// As [`check_room`].
pub fn check_room_but(
    database: &Database,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    admission: Admission,
    sent: Option<&RowId>,
) -> Result<(), StoreError> {
    let names = counted_names(database)?;
    check_admission(database, &names, settings, address, admission, sent)
}

/// Every name that holds a place in the queue: the queued range and the pending range. An unsent
/// text is no copy and holds its place in the caps by its own names, so it never counts in the
/// acknowledgement share.
pub(super) fn counted_names(reader: &impl RawRecords) -> Result<Vec<String>, StoreError> {
    let mut names = reader.names_with_prefix(QUEUED_PREFIX)?;
    names.extend(reader.names_with_prefix(PENDING_PREFIX)?);
    Ok(names)
}

/// The count caps of a copy admitted as `admission`, on `names`, every name of
/// the queued range and of the pending range read by `reader`. A kept copy replaces the pending
/// text that already holds its place, so it meets no count cap. The unsent text `sent` holds no
/// place.
#[deny(clippy::wildcard_enum_match_arm)]
fn check_admission(
    reader: &impl RawRecords,
    names: &[String],
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    admission: Admission,
    sent: Option<&RowId>,
) -> Result<(), StoreError> {
    match admission {
        Admission::Kept => {}
        Admission::Message
        | Admission::Control
        | Admission::Acknowledgement
        | Admission::Continuation => {
            check_counts(names, &unsent_names_but(reader, sent)?, address, settings)?;
        }
    }
    match admission {
        Admission::Control | Admission::Continuation => Ok(()),
        Admission::Acknowledgement => check_acknowledgement_share(names, settings),
        Admission::Message | Admission::Kept => {
            let awaiting = reader.names_with_prefix(AWAITING_PREFIX)?;
            check_awaiting(&awaiting, address, settings)
        }
    }
}

/// Queues `copy`, a new copy of the user's own send (a text, a grant-only
/// answer or an acknowledgement, by its attempt and `admission`), for `address`
/// inside the transaction of the seal, at the next sequence of the address: one
/// above the largest queued one, or 0. The message id must be free of a queued
/// copy (at any sequence), of an awaiting record and of a finished record: a
/// copy never returns to the queue.
///
/// A pair of `admission` and kind that [`Admission::admits_new_copy`] refuses is
/// refused before any row is read, and nothing is written. The caps of
/// `admission` are checked again here, against the rows of this transaction; a
/// refusal returns an error the caller propagates, which rolls the transaction
/// back (no copy, no moved ratchet).
///
/// [`Admission::Kept`] is the one move of a pending text to a queued copy: the copy carries the id,
/// the history index, the enqueue time and the network of a pending row of `address`, which is
/// deleted in the same transaction, and takes the next sequence. A fresh copy never takes the id of
/// a pending text.
///
/// # Errors
/// [`OutboxError::CopyInvalid`] for a pair `admission` does not admit, and for a kept copy whose
/// id is not pending under `address` or whose history index, enqueue time or network is not the
/// pending row's;
/// [`OutboxError::Transition`] when a queued copy, a pending text, an awaiting record or a
/// finished record has the id of a copy that is not kept; [`OutboxError::OutboxFull`];
/// [`OutboxError::SequenceExhausted`] when the address already holds a copy at
/// `u64::MAX`; [`OutboxError::RecordMalformed`] for a queued value, an awaiting
/// record or a finished record of that id that does not read;
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn enqueue_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    copy: &QueuedCopy,
    admission: Admission,
) -> Result<(), StoreError> {
    if !admission.admits_new_copy(copy.attempt().kind()) {
        return Err(OutboxError::CopyInvalid.into());
    }
    let rows = read_address_rows(transaction, address)?;
    let held = held_copy(transaction, &rows, address, copy.id())?;
    let sealed = Trigger::Sealed(copy.attempt().kind());
    match (admission, held) {
        (
            Admission::Kept,
            Some(Held::Pending {
                name,
                copy: pending,
            }),
        ) => {
            transition(Some(DeliveryState::Pending), sealed).map_err(OutboxError::from)?;
            let carried = Attempt::First {
                history_index: pending.history_index(),
            };
            if copy.attempt() != carried
                || copy.enqueued_at() != pending.enqueued_at()
                || copy.route().network() != pending.network()
            {
                return Err(OutboxError::CopyInvalid.into());
            }
            RawRecords::delete(transaction, &name)?;
        }
        (Admission::Kept, _) => return Err(OutboxError::CopyInvalid.into()),
        (_, Some(Held::Pending { .. })) => {
            let from = Some(DeliveryState::Pending);
            return Err(OutboxError::from(TransitionRefused {
                from,
                trigger: sealed,
            })
            .into());
        }
        (_, held) => {
            let existing = held.as_ref().map(Held::state);
            transition(existing, sealed).map_err(OutboxError::from)?;
        }
    }
    let sequence = rows.next_sequence()?;
    let earlier = AckReach::OwnNetwork;
    put_queued(
        transaction,
        settings,
        address,
        sequence,
        copy,
        earlier,
        admission,
    )
}

/// The one write of a queued row: the caps of `admission` and the byte cap are checked against
/// the rows of this transaction, and the copy is stored under its name at `sequence` of
/// `address`: the next one for a copy that goes last (read before the caller's own deletes, so it
/// is above every row the copy replaces), the one of the row it replaces for a copy that keeps the
/// turn of that row. `earlier` is where an earlier copy of the message may be acknowledged; the
/// network of a new message when it has none.
pub(super) fn put_queued(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    sequence: u64,
    copy: &QueuedCopy,
    earlier: AckReach,
    admission: Admission,
) -> Result<(), StoreError> {
    let names = counted_names(transaction)?;
    check_admission(transaction, &names, settings, address, admission, None)?;
    let value = copy.encode_after(earlier, sequence);
    check_bytes(counted_bytes(transaction)?, value.len(), settings)?;
    RawRecords::put(
        transaction,
        &queued_name(address, sequence, copy.attempt().kind(), copy.id()),
        &value,
    )
}

/// The stored value lengths of every queued copy, pending text and unsent text: what the byte cap
/// counts.
pub(super) fn counted_bytes(reader: &impl RawRecords) -> Result<u64, StoreError> {
    let queued = bytes_in(reader, &NameRange::all_queued())?;
    let pending = bytes_in(reader, &NameRange::all_pending())?;
    Ok(queued
        .saturating_add(pending)
        .saturating_add(unsent_bytes(reader)?))
}

/// The stored value lengths of every unsent text.
pub(super) fn unsent_bytes(reader: &impl RawRecords) -> Result<u64, StoreError> {
    bytes_in(reader, &NameRange::all_unsent())
}

/// The stored value lengths of the rows of `range`.
fn bytes_in(reader: &impl RawRecords, range: &NameRange) -> Result<u64, StoreError> {
    RawRecords::sum_value_lengths(reader, &range.first, &range.end)
}

/// The queued copy of exactly one device address with the lowest sequence, and
/// how many rows of that address were not canonical copies and were deleted.
/// The copies of one address go in the order they were queued, which is the
/// order of their ratchet steps, so a message never overtakes the one that
/// started the session; the time of a copy never decides the order.
#[derive(PartialEq, Eq)]
pub struct HeadOfLine {
    /// The copy to send next, if the address has one.
    pub copy: Option<QueuedCopy>,
    /// The rows deleted because they were not the canonical copy of their name.
    pub malformed_deleted: usize,
}

/// Reads the canonical queued copy of `address` with the lowest sequence that `passes_over` does
/// not name, and only the values up to it: the names are ordered in code, never by the backend,
/// and the values are read from the lowest on until one is the canonical copy of its name and is
/// not passed over. A copy that is passed over keeps its row. Every row examined that is not the
/// canonical copy of its name, and every name that is not canonical, is deleted.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn head_of_line(
    database: &Database,
    address: &SessionRecordAddress,
    passes_over: impl Fn(&QueuedCopy) -> bool,
) -> Result<HeadOfLine, StoreError> {
    let rows = read_address_rows(database, address)?;
    let mut malformed = rows.malformed;
    let mut head = None;
    for row in rows.canonical {
        let copy = RawRecords::get(database, &row.name)?
            .and_then(|value| canonical_queued(&row.name, &value));
        match copy {
            Some((_, copy)) if passes_over(&copy) => {}
            Some((_, copy)) => {
                head = Some(copy);
                break;
            }
            None => malformed.push(row.name),
        }
    }
    delete_names(database, &malformed)?;
    Ok(HeadOfLine {
        copy: head,
        malformed_deleted: malformed.len(),
    })
}

/// The kinds of unfinished row an account holds in the outbox: copies a node has not taken,
/// texts kept until their keys arrive, and copies a node took that no device acknowledged, which
/// a re-seal may send again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToSendKinds {
    /// At least one queued copy.
    pub queued: bool,
    /// At least one kept text.
    pub kept: bool,
    /// At least one copy awaiting its acknowledgement.
    pub awaiting: bool,
}

/// The accounts that have at least one queued row, pending text or copy awaiting its
/// acknowledgement, from the names alone, so
/// the drain starts from the contacts and no target is read from a name.
pub struct QueuedAccounts {
    queued: BTreeSet<String>,
    pending: BTreeSet<String>,
    awaiting: BTreeSet<String>,
    /// The rows deleted because their name does not start with a canonical
    /// account.
    pub malformed_deleted: usize,
}

impl QueuedAccounts {
    /// Whether any queued row, pending text or awaiting copy belongs to `account`.
    #[must_use]
    pub fn holds_account(&self, account: &AccountId) -> bool {
        let part = StoredAddressKey::account_part_of(account);
        self.queued.contains(&part) || self.pending.contains(&part) || self.awaiting.contains(&part)
    }

    /// What each account part still holds that has to go out, from the names alone: which of the
    /// three kinds of row have a name of the part. Ascending by part, which is the order of the
    /// account bytes (lower-case hex of a fixed width). No value is read and no node is asked.
    #[must_use]
    pub fn kinds_by_part(&self) -> Vec<(&str, ToSendKinds)> {
        let parts: BTreeSet<&String> = self
            .queued
            .iter()
            .chain(&self.pending)
            .chain(&self.awaiting)
            .collect();
        parts
            .into_iter()
            .map(|part| {
                let kinds = ToSendKinds {
                    queued: self.queued.contains(part),
                    kept: self.pending.contains(part),
                    awaiting: self.awaiting.contains(part),
                };
                (part.as_str(), kinds)
            })
            .collect()
    }

    /// How many accounts hold a queued row, a pending text or an awaiting copy.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queued
            .iter()
            .chain(&self.pending)
            .chain(&self.awaiting)
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// Whether no account holds a queued row, a pending text or an awaiting copy.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queued.is_empty() && self.pending.is_empty() && self.awaiting.is_empty()
    }
}

/// Reads which accounts have queued rows, pending texts or copies awaiting their acknowledgement,
/// and deletes the rows whose name cannot belong to any account: a drain starts from the contacts
/// and must look at an account whose copies all wait for an acknowledgement.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn queued_accounts(database: &Database) -> Result<QueuedAccounts, StoreError> {
    let mut queued = BTreeSet::new();
    let mut pending = BTreeSet::new();
    let mut awaiting = BTreeSet::new();
    let mut malformed = Vec::new();
    for (prefix, account_part, accounts) in [
        (
            QUEUED_PREFIX,
            queued_account_part as fn(&str) -> Option<&str>,
            &mut queued,
        ),
        (PENDING_PREFIX, pending_account_part, &mut pending),
        (AWAITING_PREFIX, awaiting_account_part, &mut awaiting),
    ] {
        for name in RawRecords::names_with_prefix(database, prefix)? {
            match account_part(&name) {
                Some(account) => {
                    accounts.insert(account.to_owned());
                }
                None => malformed.push(name),
            }
        }
    }
    delete_names(database, &malformed)?;
    Ok(QueuedAccounts {
        queued,
        pending,
        awaiting,
        malformed_deleted: malformed.len(),
    })
}

/// The contacts that still have something to send, ascending by account bytes, with what each
/// holds: the accounts of the walk of [`queued_accounts`] whose contact row is stored. The names
/// alone say which accounts hold rows; one contact row of each of them gives its account, because
/// an account is never parsed back from the digits of a name. An account with rows and no stored
/// contact (its copies are dropped as `ContactGone` at the next resend) and a contact row that
/// cannot be read are left out. No node is asked.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn accounts_to_send(database: &Database) -> Result<Vec<(AccountId, ToSendKinds)>, StoreError> {
    let held = queued_accounts(database)?;
    let mut listed = Vec::new();
    for (part, kinds) in held.kinds_by_part() {
        if let Some(account) = account_of_part(database, part)? {
            listed.push((account, kinds));
        }
    }
    Ok(listed)
}

/// The account whose names have the account part `part`, read from its contact row, because an
/// account is never parsed back from the digits of a name; `None` without a stored contact and for
/// a contact row that cannot be read.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub(super) fn account_of_part(
    database: &Database,
    part: &str,
) -> Result<Option<AccountId>, StoreError> {
    match contacts::account_of_contact_named(database, part) {
        Err(StoreError::Contact(ContactError::ContactMalformed)) => Ok(None),
        read => read,
    }
}

/// Deletes `names` in one transaction of their own; nothing to do for none.
pub(super) fn delete_names(database: &Database, names: &[String]) -> Result<(), StoreError> {
    if names.is_empty() {
        return Ok(());
    }
    database.transaction(|transaction| {
        for name in names {
            RawRecords::delete(transaction, name)?;
        }
        Ok(())
    })
}
