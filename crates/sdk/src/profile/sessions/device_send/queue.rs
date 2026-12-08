// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox of the profile (ADR 0021 section 2.6.2): the copies a seal leaves in the
//! store, and what ends them. The rules are `pigeon_core::outbox`, the rows are
//! `pigeon_store::outbox`; this module joins them to the profile: the settings and wall clock it
//! holds, the device address of a copy, and the one transaction each move runs in.
//!
//! - A seal queues its copy inside the transaction that stores the session row
//!   ([`Profile::enqueue_in`], called by `commit.rs`), so a ratchet step never leaves a copy
//!   unstored and a refusal by a cap rolls both back.
//! - A copy of a text carries the index of its history row, which the first copy of the send that
//!   commits writes in its own transaction, so a later seal of that copy can read the text back;
//!   a control copy (a grant-only answer, an acknowledgement) carries none and ends when a node
//!   takes it.
//! - A copy ends once: [`Profile::end_queued_copy`] for a node that took it, an age limit, a
//!   custodian that refused for good, a holder that changed; the copy of the next route takes
//!   its place under the same id and ends nothing; and [`QueueDrop`] for the revocation of its key and the seal of its account,
//!   inside the transaction that deletes the session rows. A copy of a text a node took awaits
//!   its acknowledgement, which [`Profile::acknowledge_copy`] reads.
//! - Every address is computed from the active holder of a device id in the stored contact, never
//!   read from a row (`SessionRecordAddress::of`).

use std::num::NonZeroU64;

use self::copy::CopyLine;
pub(crate) use self::copy::{CopyRoute, QueueCopy, SentRow};
pub(in crate::profile) use self::copy::{EnqueueError, Entry};
pub(crate) use self::pending::{Keep, KeptCopy, Recipients};
use crate::{
    error::{SdkError, StoreCause},
    profile::{
        Profile, duration_ms,
        wall_clock::{seconds_or_zero, unix_seconds},
    },
};
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::{
    MessageId,
    attempt::Attempt,
    settings::OutboxSettings,
    state::{Admission, DeliveryState, DropReason, Trigger},
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    identity_records::device_list::RemoteDevice,
    random::uniform::UniformUse,
    session::record::{SessionRecordAddress, SessionRecordKeyPrefix},
};
use pigeon_store::{
    contact_removal,
    database::Transaction,
    error::{HistoryError, OutboxError, SeenMessageError, StoreError},
    history,
    outbox::{self, QueuedCopy},
    seen_messages,
};

#[cfg(test)]
pub(crate) mod ack_fault;
mod copy;
mod pending;
mod reseal;

/// What a deletion of session rows needs to drop the queued copies of the
/// keys it deletes: the settings of the outbox and the time of the drop, which
/// is only the `finished_at` of a status record.
#[derive(Clone, Copy)]
pub(in crate::profile) struct QueueDrop {
    settings: OutboxSettings,
    now: u64,
}

impl QueueDrop {
    /// The drop of a profile at `clock`, stamped as [`seconds_or_zero`]: a drop
    /// is never refused for a clock before 1970.
    pub(in crate::profile) fn at(settings: OutboxSettings, clock: &dyn Clock) -> Self {
        Self {
            settings,
            now: seconds_or_zero(clock),
        }
    }

    /// Deletes the contact `account` with every record of it and writes its tombstone, in the
    /// caller's transaction; the queued copies and the copies awaiting their acknowledgement end
    /// as `ContactGone` at the time of this drop (ADR 0011 section 2.6.7, "The tombstone").
    pub(in crate::profile) fn deleted_contact(
        &self,
        transaction: &Transaction<'_>,
        account: &AccountId,
    ) -> Result<(), StoreError> {
        contact_removal::delete_contact_in(transaction, &self.settings, account, self.now)
    }

    /// Drops every queued copy of each of `keys` of `account`, under any
    /// device id, as `Revoked`, in the transaction that deletes their session
    /// rows (ADR 0011 section 2.6 point 6.5). A full outbox never blocks it.
    pub(in crate::profile) fn revoked(
        &self,
        transaction: &Transaction<'_>,
        prefix: &SessionRecordKeyPrefix,
    ) -> Result<(), StoreError> {
        outbox::drop_key_in(
            transaction,
            &self.settings,
            prefix,
            DropReason::Revoked,
            self.now,
        )
        .map(drop)
    }
}

impl Profile {
    /// The outbox settings of this profile.
    pub(crate) fn outbox_settings(&self) -> OutboxSettings {
        // A `Copy` value written in one assignment: a poisoned lock holds a
        // whole value.
        *self
            .outbox_settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Sets the outbox settings for the sends and drains that follow. Held in
    /// memory, the default at every open.
    #[cfg(test)]
    pub(crate) fn set_outbox_settings(&self, settings: OutboxSettings) {
        *self
            .outbox_settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = settings;
    }

    /// The drop of the queued copies of a deleted session row, with the
    /// settings and the time of this profile.
    pub(in crate::profile) fn queue_drop(&self) -> QueueDrop {
        QueueDrop::at(self.outbox_settings(), self.wall_clock.as_ref())
    }

    /// The time of the wall clock in unix seconds, for the time a copy was
    /// queued and for its age. Errors: `ClockBeforeEpoch`: a copy cannot be
    /// stamped with a time that is not one.
    pub(crate) fn outbox_now(&self) -> Result<u64, SdkError> {
        Ok(unix_seconds(self.wall_clock.as_ref())?)
    }

    /// The `drop_queued_for_account` of the seal of an account (ADR 0011 point
    /// 6.5; ADR 0022 section 2.6, "Client-side rules"): drops every
    /// queued copy of every device of `account` as `AccountSealed`, in the
    /// caller's transaction, which it never opens. For the own account this
    /// drops the copies to the own devices; the copies to contacts stop with
    /// the seal's refusal to send. Returns how many copies were dropped.
    ///
    /// The seal path (milestone M2.9, ADR 0022) calls this; until it is built only its
    /// transaction test does, so it exists in test builds only.
    ///
    /// # Errors
    /// [`StoreError::BackendFault`] and the authentication errors of the
    /// store: a full outbox never refuses a drop.
    #[cfg(test)]
    pub(crate) fn drop_queued_for_account(
        &self,
        transaction: &Transaction<'_>,
        account: &AccountId,
    ) -> Result<usize, StoreError> {
        self.drop_account_in(transaction, account, DropReason::AccountSealed)
    }

    /// Drops every queued copy of every device of `account` for `reason`, in
    /// the caller's transaction.
    fn drop_account_in(
        &self,
        transaction: &Transaction<'_>,
        account: &AccountId,
        reason: DropReason,
    ) -> Result<usize, StoreError> {
        let drop = self.queue_drop();
        outbox::drop_queued_for_account(transaction, &drop.settings, account, reason, drop.now)
    }

    /// Refuses a send of a copy admitted as `admission` to `device` while one
    /// more copy would pass a count cap (for a text the awaiting caps too, for
    /// an acknowledgement the acknowledgement share of the total cap): the
    /// cheap check before the seal, which reads names only, so a refusal spends
    /// no ratchet step, bundle fetch or network work (the byte cap is checked
    /// in the commit, where the size of the copy is known). Errors:
    /// `OutboxFull`.
    pub(crate) fn check_outbox_room(
        &self,
        device: &RemoteDevice,
        admission: Admission,
    ) -> Result<(), SdkError> {
        let address = SessionRecordAddress::of(device)?;
        outbox::check_room(&self.database, &self.outbox_settings(), &address, admission)
            .map_err(outbox_refusal)
    }

    /// Queues `blob`, the seal of `queue.id` admitted as `admission`, for
    /// `device` inside the transaction `transaction` that stores the session
    /// row it belongs to (`commit.rs`). The caps are checked again there
    /// against the rows of the transaction; a refusal rolls the transaction
    /// back, so the ratchet does not move and no copy exists.
    ///
    /// By its line the copy is a new one (a text carries the index of its history row, which
    /// this transaction writes when no earlier copy of the send did, from `text`), the copy of
    /// the next route that replaces the queued copy of its id, the one new seal of a copy that
    /// awaits its acknowledgement, or the one seal of a pending text, which deletes the pending row
    /// of its id. Returns the index of the history row this transaction wrote.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(in crate::profile) fn enqueue_in(
        &self,
        transaction: &Transaction<'_>,
        device: &RemoteDevice,
        queue: &QueueCopy,
        entry: Entry<'_>,
        blob: &[u8],
        now: u64,
    ) -> Result<Option<u64>, EnqueueError> {
        let address = SessionRecordAddress::of(device)
            .map_err(|_| StoreError::from(OutboxError::AddressInvalid))?;
        let settings = self.outbox_settings();
        let enqueued_at = queue.queued_at(now);
        match &queue.line {
            CopyLine::Reroute => {
                outbox::reroute_in(
                    transaction,
                    &settings,
                    &address,
                    &queue.id,
                    queue.route.to_store(),
                    blob.to_vec(),
                )?;
                Ok(None)
            }
            CopyLine::Reseal { history_index, .. } => {
                let copy = QueuedCopy::new(
                    queue.id,
                    enqueued_at,
                    queue.route.to_store(),
                    Attempt::Reseal {
                        history_index: *history_index,
                    },
                    blob.to_vec(),
                )?;
                outbox::reseal_in(transaction, &settings, &address, &copy)?;
                Ok(None)
            }
            CopyLine::Kept { history_index, .. } => {
                let copy = QueuedCopy::new(
                    queue.id,
                    enqueued_at,
                    queue.route.to_store(),
                    Attempt::First {
                        history_index: *history_index,
                    },
                    blob.to_vec(),
                )?;
                outbox::enqueue_in(transaction, &settings, &address, &copy, Admission::Kept)?;
                Ok(None)
            }
            CopyLine::Fresh(row) => {
                let (attempt, written) = Self::attempt_of_new_copy(
                    transaction,
                    &self.history_settings(),
                    device,
                    row.as_deref(),
                    &entry,
                )?;
                let copy = QueuedCopy::new(
                    queue.id,
                    enqueued_at,
                    queue.route.to_store(),
                    attempt,
                    blob.to_vec(),
                )?;
                outbox::enqueue_in(transaction, &settings, &address, &copy, entry.admission)?;
                // A copy that settles an owed entry carries its acknowledgement only while the
                // entry is still owed: a second settle rolls the transaction back, so one id
                // never has two acknowledgements queued.
                if let Some((sender, id)) = &queue.settles
                    && !seen_messages::settle_in(transaction, sender, id)?
                {
                    return Err(StoreError::from(SeenMessageError::SeenMessageNotOwed).into());
                }
                Ok(written)
            }
        }
    }

    /// The attempt a new copy carries and the index of the history row this transaction wrote
    /// for it, if it did: a text takes the index of the row of its send, written here by the
    /// first copy that commits; a control copy has no text.
    fn attempt_of_new_copy(
        transaction: &Transaction<'_>,
        history_settings: &HistorySettings,
        device: &RemoteDevice,
        row: Option<&SentRow>,
        entry: &Entry<'_>,
    ) -> Result<(Attempt, Option<u64>), EnqueueError> {
        match (entry.admission, row, entry.text) {
            (Admission::Control | Admission::Acknowledgement, None, _) => {
                Ok((Attempt::Control, None))
            }
            (Admission::Message, Some(row), Some(text)) => {
                let (index, written) = if let Some(index) = row.index() {
                    Self::ensure_row_is_still_the_text(transaction, device, row, text, index)?;
                    (index, None)
                } else {
                    let index = Self::write_sent_row(
                        transaction,
                        history_settings,
                        device.account_id(),
                        row.time_ms(),
                        text,
                    )
                    .map_err(EnqueueError::HistoryRow)?;
                    (index, Some(index))
                };
                Ok((
                    Attempt::First {
                        history_index: index,
                    },
                    written,
                ))
            }
            _ => Err(StoreError::from(OutboxError::CopyInvalid).into()),
        }
    }

    /// Refuses a later copy of a send whose history row is not the text of the send any more: a
    /// handle that deleted the conversation and wrote a new row between two commits leaves the
    /// cached `index` naming another text, which the copy would carry to the re-seal.
    fn ensure_row_is_still_the_text(
        transaction: &Transaction<'_>,
        device: &RemoteDevice,
        row: &SentRow,
        text: &[u8],
        index: u64,
    ) -> Result<(), EnqueueError> {
        let held = history::sent_message_in(transaction, device.account_id(), index)
            .map_err(EnqueueError::HistoryRow)?;
        match held {
            Some(message) if message.time_ms() == row.time_ms() && message.text() == text => Ok(()),
            _ => Err(EnqueueError::HistoryRow(
                HistoryError::HistoryDamaged.into(),
            )),
        }
    }

    /// Reads an acknowledgement of copy `id` that `sender` sent on its session,
    /// in a transaction of its own: the copy ends as `Acknowledged` only when
    /// it awaits its acknowledgement under the address of `sender`. Anything
    /// else (an unknown, queued or finished copy, a copy of another address)
    /// changes nothing. Returns whether it moved.
    pub(crate) fn acknowledge_copy(
        &self,
        sender: &RemoteDevice,
        id: &MessageId,
    ) -> Result<bool, SdkError> {
        let address = SessionRecordAddress::of(sender)?;
        let settings = self.outbox_settings();
        let now = self.stamp_seconds();
        #[cfg(test)]
        ack_fault::fail_when_armed()?;
        Ok(self.database.transaction(|transaction| {
            outbox::acknowledge_in(transaction, &settings, &address, id, now)
        })?)
    }

    /// Ends the queued copy `id` of `device` with `trigger`, in a transaction of
    /// its own: a node took it, its age passed, its custodian refused it for
    /// good, the holder of the device id changed, or the copy of the next route
    /// replaced it. A copy that is not queued
    /// (already ended by a drop) is not an error: the end of a copy happens
    /// once, and a drop that came first is the end.
    pub(crate) fn end_queued_copy(
        &self,
        device: &RemoteDevice,
        id: &MessageId,
        trigger: Trigger,
    ) -> Result<(), SdkError> {
        let address = SessionRecordAddress::of(device)?;
        let settings = self.outbox_settings();
        let now = self.stamp_seconds();
        let ended = self.database.transaction(|transaction| {
            outbox::finish_in(transaction, &settings, &address, id, trigger, now)
        });
        match ended {
            Err(StoreError::Outbox(OutboxError::Transition(_))) => Ok(()),
            other => Ok(other?),
        }
    }

    /// Drops every queued copy of exactly `device`'s address for `reason`, in a
    /// transaction of its own: the holder of the id is no longer this key.
    pub(crate) fn drop_queued_for_address(
        &self,
        address: &SessionRecordAddress,
        reason: DropReason,
    ) -> Result<usize, SdkError> {
        let settings = self.outbox_settings();
        let now = self.stamp_seconds();
        Ok(self.database.transaction(|transaction| {
            outbox::drop_address_in(transaction, &settings, address, reason, now)
        })?)
    }

    /// Ends as `Failed(Expired)` every queued copy of every device of
    /// `account` that is past the age limit, under every address of the
    /// account and in a transaction of its own. It needs no node and no active
    /// holder, so a contact whose nodes are gone still gives its room back.
    /// Returns how many copies it ended.
    pub(crate) fn expire_queued_for_account(&self, account: &AccountId) -> Result<usize, SdkError> {
        let settings = self.outbox_settings();
        let now = self.outbox_now()?;
        Ok(self.database.transaction(|transaction| {
            outbox::expire_account_in(transaction, &settings, account, now)
        })?)
    }

    /// The copy of `device` that goes next: the queued one with the lowest
    /// sequence, or `None`. Rows that are not canonical copies are deleted.
    pub(crate) fn queue_head(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<QueuedCopy>, SdkError> {
        Ok(outbox::head_of_line(&self.database, address)?.copy)
    }

    /// Whether any copy of the account `account` is queued or awaits its acknowledgement, from
    /// names alone: the drain skips an account with none before it asks a node.
    pub(crate) fn queues_account(&self, account: &AccountId) -> Result<bool, SdkError> {
        Ok(outbox::queued_accounts(&self.database)?.holds_account(account))
    }

    /// Whether any copy of the account `account` is queued, that is, no node took it: only those
    /// need a node to be sent. A pending text needs one only when the local rules let it move.
    pub(crate) fn holds_unsent_copy(&self, account: &AccountId) -> Result<bool, SdkError> {
        Ok(outbox::queued_accounts(&self.database)?.holds_queued(account))
    }

    /// The account of the queued copies has no stored contact: they can never
    /// be sent, so they are dropped as `ContactGone`, in a transaction of
    /// their own. Returns how many were dropped.
    pub(crate) fn drop_queued_for_gone_contact(
        &self,
        account: &AccountId,
    ) -> Result<usize, SdkError> {
        Ok(self.database.transaction(|transaction| {
            self.drop_account_in(transaction, account, DropReason::ContactGone)
        })?)
    }

    /// The state of copy `id` of the device at `address`: queued, awaiting its
    /// acknowledgement, or the state of its finished record; `None` when it
    /// never existed or its record was pruned.
    pub(crate) fn queue_state(
        &self,
        address: &SessionRecordAddress,
        id: &MessageId,
    ) -> Result<Option<DeliveryState>, SdkError> {
        Ok(outbox::delivery_state(&self.database, address, id)?)
    }

    /// The state of copy `id` whichever device key held its device id when it
    /// was sealed: queued, awaiting its acknowledgement, or the state of its
    /// finished record; `None` when it never existed or its record was pruned.
    pub(crate) fn copy_state(&self, id: &MessageId) -> Result<Option<DeliveryState>, SdkError> {
        Ok(outbox::state_of_copy(&self.database, id)?)
    }

    /// Queues `blob` as a control copy for `device` at `queued_at` in a
    /// transaction of its own, as a seal does, so the tests of the layers
    /// above need no seal to have a copy.
    #[cfg(test)]
    pub(crate) fn queue_copy_for_test(
        &self,
        device: &RemoteDevice,
        queue: &QueueCopy,
        blob: &[u8],
        queued_at: u64,
    ) -> Result<(), SdkError> {
        self.queue_admitted_for_test(device, queue, Admission::Control, blob, queued_at)
    }

    /// [`Profile::queue_copy_for_test`] for a copy admitted as `admission`.
    #[cfg(test)]
    pub(crate) fn queue_admitted_for_test(
        &self,
        device: &RemoteDevice,
        queue: &QueueCopy,
        admission: Admission,
        blob: &[u8],
        queued_at: u64,
    ) -> Result<(), SdkError> {
        let entry = Entry {
            admission,
            text: None,
        };
        Ok(self.database.transaction(|transaction| {
            self.enqueue_in(transaction, device, queue, entry, blob, queued_at)
                .map(drop)
                .map_err(EnqueueError::into_store)
        })?)
    }

    /// Prunes the finished records past their retention, in a transaction of
    /// its own.
    pub(crate) fn prune_finished_copies(&self) -> Result<usize, SdkError> {
        let settings = self.outbox_settings();
        let now = self.stamp_seconds();
        Ok(self
            .database
            .transaction(|transaction| outbox::prune_terminal_in(transaction, &settings, now))?)
    }

    /// One uniform whole number below `bound` for the jitter of a wait, from
    /// the hedged generator of this profile (ADR 0013 row 36). A failed draw
    /// is the longest wait: the trait of the schedule has no error channel and
    /// the longest wait costs only time.
    pub(crate) fn outbox_retry_jitter(&self, bound: u64, clock: &dyn Clock) -> u64 {
        let Some(bound) = NonZeroU64::new(bound) else {
            return 0;
        };
        self.vault
            .uniform_below(UniformUse::OutboxRetryJitter, bound, clock)
            .unwrap_or(longest_draw(bound))
    }

    /// The wait in milliseconds before the next attempt at an address that has
    /// failed `failures` times in a row: the backoff of the outbox settings with
    /// its jitter from [`Profile::outbox_retry_jitter`] (ADR 0013 row 36).
    pub(crate) fn outbox_wait_ms(&self, failures: u32, clock: &dyn Clock) -> u64 {
        duration_ms(
            self.outbox_settings()
                .next_attempt(failures, |bound| self.outbox_retry_jitter(bound, clock)),
        )
    }
}

/// The largest whole number below `bound`: the draw that a failed draw falls back to, the
/// longest wait.
const fn longest_draw(bound: NonZeroU64) -> u64 {
    bound.get() - 1
}

/// An `OutboxFull` of the store as the error of the sdk; every other store
/// error stays a store error.
pub(in crate::profile) fn outbox_refusal(error: StoreError) -> SdkError {
    match error {
        StoreError::Outbox(OutboxError::OutboxFull(which)) => SdkError::OutboxFull(which.into()),
        other => other.into(),
    }
}

/// The refusal of a cap that came out of the commit transaction as a store
/// error, as the error of the sdk; every other error stays as it is.
pub(super) fn refusal_of(error: SdkError) -> SdkError {
    match error {
        SdkError::Store(StoreCause(store)) => outbox_refusal(store),
        other => other,
    }
}

#[cfg(test)]
mod tests;
