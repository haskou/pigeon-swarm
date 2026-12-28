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
//!   refusal for good by every node of the target, a control copy that nothing can take (no ticket
//!   or room while a grant is held, or its grant withheld or refused), a holder that changed; the
//!   copy of the next route takes its place under the same id and ends nothing; and `QueueDrop`
//!   (`directory/queue_drop.rs`) for the revocation of its key and the seal of its account, inside
//!   the transaction that deletes the session rows. A copy of a text a node took awaits its
//!   acknowledgement, which [`Profile::acknowledge_copy`] reads.
//! - Every address is computed from the active holder of a device id in the stored contact, never
//!   read from a row (`SessionRecordAddress::of`).

use std::num::NonZeroU64;

use self::copy::CopyLine;
pub(crate) use self::copy::{CopyRoute, QueueCopy, SentRow};
pub(in crate::profile) use self::copy::{EnqueueError, Entry};
pub(crate) use self::pending::{Keep, KeptCopy, Recipients};
#[cfg(test)]
use crate::profile::write_setting;
use crate::{
    error::{SdkError, StoreCause, UnsentRefused},
    profile::{Profile, UseOfNetwork, duration_ms, read_setting, wall_clock::unix_seconds},
};
use pigeon_core::history::{row_id::RowId, settings::HistorySettings};
use pigeon_core::outbox::{
    MessageId,
    attempt::Attempt,
    inbox_read::{OwnMailboxes, QueuedAge, queued_age},
    settings::OutboxSettings,
    state::{Admission, DeliveryState, DropReason, Trigger},
};
use pigeon_crypto::{
    account::AccountId, clock::Clock, identity_records::device_list::RemoteDevice,
    random::uniform::UniformUse, session::record::SessionRecordAddress,
};
use pigeon_store::{
    database::Transaction,
    error::{OutboxError, SeenMessageError, StoreError},
    outbox::{self, AccountLeft, QueuedCopy, SealedBlob},
    seen_messages,
};

#[cfg(test)]
pub(crate) mod ack_fault;
mod copy;
mod pending;
mod reseal;

impl Profile {
    /// The outbox settings of this profile.
    pub(crate) fn outbox_settings(&self) -> OutboxSettings {
        read_setting(&self.outbox_settings)
    }

    /// Sets the outbox settings for the sends and drains that follow. Held in
    /// memory, the default at every open.
    #[cfg(test)]
    pub(crate) fn set_outbox_settings(&self, settings: OutboxSettings) {
        write_setting(&self.outbox_settings, settings);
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
        self.queue_drop()
            .dropped_account(transaction, account, reason)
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
        self.check_outbox_room_but(device, admission, None)
    }

    /// As [`Profile::check_outbox_room`], for the send of the unsent text `sent`: it leaves out the
    /// place of that text, which the first copy of the send takes. Errors: `OutboxFull`.
    pub(crate) fn check_outbox_room_but(
        &self,
        device: &RemoteDevice,
        admission: Admission,
        sent: Option<&RowId>,
    ) -> Result<(), SdkError> {
        let address = SessionRecordAddress::of(device)?;
        let settings = self.outbox_settings();
        outbox::check_room_but(&self.database, &settings, &address, admission, sent)
            .map_err(outbox_refusal)
    }

    /// Queues `sealed`, the seal of `queue.id` admitted as `admission` with the state it was made
    /// on, for `device` inside the transaction `transaction` that stores the session
    /// row it belongs to (`commit.rs`). The caps are checked again there
    /// against the rows of the transaction; a refusal rolls the transaction
    /// back, so the ratchet does not move and no copy exists.
    ///
    /// By its line the copy is a new one (a text carries the index of its history row, which
    /// this transaction writes when no earlier copy of the send did, from `text`), the copy of
    /// the next route that replaces the queued copy of its id, the one new seal of a copy that
    /// awaits its acknowledgement, or the one seal of a pending text, which deletes the pending row
    /// of its id. Returns the index of the history row this transaction wrote.
    ///
    /// `used` is the use of the network the copy goes in, as its send began: a copy for another
    /// network is refused as `CopyInvalid`, and a use that is over as `NetworkNotInUse`.
    #[deny(clippy::wildcard_enum_match_arm)]
    #[expect(
        clippy::too_many_arguments,
        reason = "one queued copy: where it is written, by which right, for whom, what and when"
    )]
    pub(in crate::profile) fn enqueue_in(
        &self,
        transaction: &Transaction<'_>,
        used: &UseOfNetwork,
        device: &RemoteDevice,
        queue: &QueueCopy,
        entry: Entry<'_>,
        sealed: SealedBlob<'_>,
        now: u64,
    ) -> Result<Option<u64>, EnqueueError> {
        if queue.route.network() != used.as_proto().as_bytes() {
            return Err(StoreError::from(OutboxError::CopyInvalid).into());
        }
        self.in_use_in(transaction, used)?;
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
                    sealed,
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
                    sealed,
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
                    sealed,
                )?;
                outbox::enqueue_in(transaction, &settings, &address, &copy, Admission::Kept)?;
                Ok(None)
            }
            CopyLine::Fresh(row) => {
                let (attempt, written) = Self::attempt_of_new_copy(
                    transaction,
                    &self.history_settings(),
                    (device, queue.id),
                    row.as_deref(),
                    &entry,
                )?;
                let copy = QueuedCopy::new(
                    queue.id,
                    enqueued_at,
                    queue.route.to_store(),
                    attempt,
                    sealed,
                )?;
                outbox::enqueue_in(transaction, &settings, &address, &copy, entry.admission)?;
                // A copy that settles an owed entry carries its acknowledgement only while the
                // entry is still owed in the network of the copy: any other settle rolls the
                // transaction back, so one entry never has two acknowledgements queued.
                if let Some((sender, id)) = &queue.settles
                    && !seen_messages::settle_in(transaction, sender, id, queue.route.network())?
                {
                    return Err(StoreError::from(SeenMessageError::SeenMessageNotOwed).into());
                }
                Ok(written)
            }
        }
    }

    /// The attempt a new copy carries and the index of the history row this transaction wrote
    /// for it, if it did: a text takes the index of the row of its send, written here by the
    /// first copy that commits, which also lists `copy` (its device and its id) in the pointer
    /// of the row; a control copy has no text.
    fn attempt_of_new_copy(
        transaction: &Transaction<'_>,
        history_settings: &HistorySettings,
        copy: (&RemoteDevice, MessageId),
        row: Option<&SentRow>,
        entry: &Entry<'_>,
    ) -> Result<(Attempt, Option<u64>), EnqueueError> {
        match (entry.admission, row, entry.text) {
            (Admission::Control | Admission::Acknowledgement, None, _) => {
                Ok((Attempt::Control, None))
            }
            (Admission::Message, Some(row), Some(text)) => {
                let (device, id) = copy;
                let (index, wrote) = Self::row_of_keep(
                    transaction,
                    history_settings,
                    device.account_id(),
                    row,
                    text,
                    &[(device.device_id().get(), id)],
                )?;
                Ok((
                    Attempt::First {
                        history_index: index,
                    },
                    wrote.then_some(index),
                ))
            }
            _ => Err(StoreError::from(OutboxError::CopyInvalid).into()),
        }
    }

    /// Reads an acknowledgement of copy `id` that `sender` sent on its session,
    /// in a transaction of its own: the copy ends as `Acknowledged` only when
    /// it awaits its acknowledgement under the address of `sender`, or was sealed again and is
    /// still queued there. Anything else (an unknown or finished copy, a queued one that no node
    /// took, a copy of another address) changes nothing. Returns whether it moved.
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
    /// its own: a node took it, its age passed, every node of the target refused
    /// it for good, nothing can take a control copy (no ticket or room while a grant is held, or
    /// its grant withheld or refused), the holder of the device id changed, or the copy of the
    /// next route replaced it. A copy that is not queued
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

    /// Ends as `Failed(Expired)` every queued copy of every device of `account` that is past the
    /// age limit, under every address of the account, in whatever network it was sent, and in a
    /// transaction of its own. It needs no active holder, so a contact whose nodes are gone still
    /// gives its room back. A copy that was sealed again ends only when `mailboxes` proves that no
    /// acknowledgement of its first copy waits. Returns what it did to the queued copies.
    pub(crate) fn expire_queued_for_account(
        &self,
        account: &AccountId,
        mailboxes: &OwnMailboxes,
    ) -> Result<outbox::ExpiredCopies, SdkError> {
        self.sweep_contact(account)?;
        let settings = self.outbox_settings();
        let now = self.outbox_now()?;
        Ok(self.database.transaction(|transaction| {
            outbox::expire_account_in(transaction, &settings, account, now, mailboxes)
        })?)
    }

    /// The copy of `device` that goes next: the queued one with the lowest
    /// sequence, or `None`. Rows that are not canonical copies are deleted. A copy of another
    /// network than the one `mailboxes` were read for, and one that waits for the inbox by what is
    /// known of them, is passed over: it is not sent, so it holds no copy behind it.
    pub(crate) fn queue_head(
        &self,
        address: &SessionRecordAddress,
        mailboxes: &OwnMailboxes,
    ) -> Result<Option<QueuedCopy>, SdkError> {
        self.sweep_contact_of(address)?;
        let now = self.outbox_now()?;
        let held = |copy: &QueuedCopy| {
            !mailboxes.drains(copy.route().network())
                || self.age_at_send(copy, now, mailboxes) == QueuedAge::WaitsForInbox
        };
        Ok(outbox::head_of_line(&self.database, address, held)?.copy)
    }

    /// What `copy`, about to be sent, may do at `now`, by what is known of the `mailboxes`.
    pub(crate) fn age_at_send(
        &self,
        copy: &QueuedCopy,
        now: u64,
        mailboxes: &OwnMailboxes,
    ) -> QueuedAge {
        queued_age(
            &self.outbox_settings(),
            copy.attempt().kind(),
            copy.route().network(),
            copy.enqueued_at(),
            now,
            mailboxes,
        )
    }

    /// Whether any copy of the account `account` is queued or awaits its acknowledgement, from
    /// names alone: the drain skips an account with none before it asks a node.
    pub(crate) fn queues_account(&self, account: &AccountId) -> Result<bool, SdkError> {
        Ok(outbox::queued_accounts(&self.database)?.holds_account(account))
    }

    /// The contacts that still have something in the outbox that has to go out and what each
    /// holds, ascending by account bytes, from the names and the contact rows alone: no node is
    /// asked.
    pub(crate) fn accounts_to_send(
        &self,
    ) -> Result<Vec<(AccountId, outbox::ToSendKinds)>, SdkError> {
        Ok(outbox::accounts_to_send(&self.database)?)
    }

    /// What `account` still holds in the outbox, from the rows: the copies and kept texts to
    /// send of each device address, and the copies that wait for their acknowledgement.
    pub(crate) fn outbox_left_rows(&self, account: &AccountId) -> Result<AccountLeft, SdkError> {
        self.sweep_contact(account)?;
        Ok(outbox::left_of_account(&self.database, account)?)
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

    /// The states of the copies `ids`, as [`Profile::copy_state`] gives each, in the
    /// order asked and read in one batch: the messages of a history page. A record that is not
    /// the copy of its name is the error of that id alone.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the names of the outbox cannot be read.
    pub(crate) fn copy_states(
        &self,
        ids: &[MessageId],
    ) -> Result<Vec<Result<Option<DeliveryState>, SdkError>>, SdkError> {
        Ok(outbox::states_of_copies(&self.database, ids)?
            .into_iter()
            .map(|state| state.map_err(SdkError::from))
            .collect())
    }

    /// Queues `blob` as a control copy for `device` at `queued_at` in a
    /// transaction of its own, as a seal does, so the tests of the layers
    /// above need no seal to have a copy.
    #[cfg(test)]
    pub(crate) fn queue_copy_for_tests(
        &self,
        device: &RemoteDevice,
        queue: &QueueCopy,
        blob: &[u8],
        queued_at: u64,
    ) -> Result<(), SdkError> {
        self.queue_admitted_for_tests(device, queue, Admission::Control, blob, queued_at)
    }

    /// [`Profile::queue_copy_for_tests`] for a copy admitted as `admission`.
    #[cfg(test)]
    pub(crate) fn queue_admitted_for_tests(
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
        let used = self.use_for_tests(queue.route.network());
        Ok(self.database.transaction(|transaction| {
            self.enqueue_in(
                transaction,
                &used,
                device,
                queue,
                entry,
                SealedBlob::for_tests(blob),
                queued_at,
            )
            .map(drop)
            .map_err(EnqueueError::into_store)
        })?)
    }

    /// Queues one unsent copy `id` for `device` in the network `public` as of `queued_at` (unix
    /// seconds), bypassing the send path, to give the age limit something to end.
    #[cfg(test)]
    pub(crate) fn plant_queued_copy_for_tests(
        &self,
        device: &RemoteDevice,
        id: MessageId,
        queued_at: u64,
    ) {
        let address = SessionRecordAddress::of(device).unwrap();
        let settings = self.outbox_settings();
        let copy = QueuedCopy::new(
            id,
            queued_at,
            outbox::Route::Mailbox {
                network: b"public".to_vec(),
            },
            Attempt::First { history_index: 1 },
            SealedBlob::for_tests(&[1, 2, 3]),
        )
        .unwrap();
        self.database
            .transaction(|transaction| {
                outbox::enqueue_in(transaction, &settings, &address, &copy, Admission::Message)
            })
            .unwrap();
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

/// The error of the sdk for a refusal of the outbox: a full outbox and the refusals of an unsent
/// text as their own variants; every other store error stays a store error.
pub(in crate::profile) fn outbox_refusal(error: StoreError) -> SdkError {
    match error {
        StoreError::Outbox(OutboxError::OutboxFull(which)) => SdkError::OutboxFull(which.into()),
        StoreError::Outbox(OutboxError::UnsentNotThere) => UnsentRefused::NotThere.into(),
        StoreError::Outbox(OutboxError::UnsentOfAnotherAccount) => {
            UnsentRefused::OtherAccount.into()
        }
        StoreError::Outbox(OutboxError::UnsentAlreadySent) => UnsentRefused::AlreadyStored.into(),
        other => other.into(),
    }
}

/// The refusal of the outbox that came out of the commit transaction as a store
/// error, as the error of the sdk; every other error stays as it is.
pub(super) fn refusal_of(error: SdkError) -> SdkError {
    match error {
        SdkError::Store(StoreCause(store)) => outbox_refusal(store),
        other => other,
    }
}

#[cfg(test)]
mod tests;
