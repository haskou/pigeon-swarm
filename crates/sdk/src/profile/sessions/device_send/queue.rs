// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox of the profile (ADR 0021 section 2.6.2): the copies a seal leaves in the
//! store, and what ends them. The rules are `pigeon_core::outbox`, the rows are
//! `pigeon_store::outbox`; this module joins them to the profile: the settings and wall clock it
//! holds, the device address of a copy, and the one transaction each move runs in.
//!
//! - A seal queues its copy inside the transaction that stores the session row
//!   ([`Profile::enqueue_in`], called by `commit.rs`), so a ratchet step never leaves a copy
//!   unstored and a refusal by a cap rolls both back.
//! - A copy of a text carries the index its history row takes, read in the same transaction, so
//!   a later seal of that copy can read the text back; a control copy (a grant-only answer, an
//!   acknowledgement) carries none and ends when a node takes it.
//! - A copy ends once: [`Profile::end_queued_copy`] for a node that took it, an age limit, a
//!   custodian that refused for good, a holder that changed, the copy of the next route that
//!   replaced it; and [`QueueDrop`] for the revocation of its key and the seal of its account,
//!   inside the transaction that deletes the session rows. A copy of a text a node took awaits
//!   its acknowledgement, which [`Profile::acknowledge_copy`] reads.
//! - Every address is computed from the active holder of a device id in the stored contact, never
//!   read from a row (`SessionRecordAddress::of`).

use std::num::NonZeroU64;

use crate::{
    error::{SdkError, StoreCause},
    profile::{Profile, wall_clock::unix_seconds},
};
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
    error::{OutboxError, StoreError},
    history,
    outbox::{self, QueuedCopy, Route},
};

/// Where a queued copy goes: the route the seal was made for.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum CopyRoute {
    /// A `Put` into the mailbox of a grant of the network `network` (its id
    /// bytes), sealed at the size of a put; it goes by the grant of that
    /// network only.
    Mailbox {
        /// The network id bytes.
        network: Vec<u8>,
    },
    /// An intro blob sealed with the bundle of the node `custodian` (its peer
    /// id) and sent to that node only.
    Intro {
        /// The node peer id of the custodian.
        custodian: Vec<u8>,
    },
}

/// The copy a seal leaves in the queue: its identity and where it goes. Made by
/// the route, which decides the seal (a `Put` at the size of a put, an intro
/// blob at the size of an intro, per custodian).
#[derive(Clone)]
pub(crate) struct QueueCopy {
    pub(crate) id: MessageId,
    pub(crate) route: CopyRoute,
}

impl QueueCopy {
    /// A copy with a fresh id for `route` (ADR 0013 row 35).
    pub(crate) fn fresh(route: CopyRoute) -> Self {
        Self {
            id: MessageId::fresh(),
            route,
        }
    }

    /// The route as the store keeps it.
    fn store_route(&self) -> Route {
        match &self.route {
            CopyRoute::Mailbox { network } => Route::Mailbox {
                network: network.clone(),
            },
            CopyRoute::Intro { custodian } => Route::Intro {
                custodian: custodian.clone(),
            },
        }
    }
}

/// What a deletion of session rows needs to drop the queued copies of the
/// keys it deletes: the settings of the outbox and the time of the drop, which
/// is only the `finished_at` of a status record.
#[derive(Clone, Copy)]
pub(in crate::profile) struct QueueDrop {
    settings: OutboxSettings,
    now: u64,
}

impl QueueDrop {
    /// The drop of a profile at `clock`. A clock before 1970 gives the time 0:
    /// the time is shown and pruned by, never decided on, so a drop is never
    /// refused for it.
    pub(in crate::profile) fn at(settings: OutboxSettings, clock: &dyn Clock) -> Self {
        Self {
            settings,
            now: unix_seconds(clock).unwrap_or(0),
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
    /// row it belongs to (`commit.rs`). A copy of a text carries the index the
    /// next history row of the device's account takes, read in this
    /// transaction. The caps are checked again there against the rows of the
    /// transaction; a refusal rolls the transaction back, so the ratchet does
    /// not move and no copy exists.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(in crate::profile) fn enqueue_in(
        &self,
        transaction: &Transaction<'_>,
        device: &RemoteDevice,
        queue: &QueueCopy,
        admission: Admission,
        blob: &[u8],
        enqueued_at: u64,
    ) -> Result<(), StoreError> {
        let address = SessionRecordAddress::of(device).map_err(|_| OutboxError::AddressInvalid)?;
        let attempt = match admission {
            Admission::Control | Admission::Acknowledgement => Attempt::Control,
            Admission::Message => Attempt::First {
                history_index: history::next_index(transaction, device.account_id())?,
            },
        };
        let copy = QueuedCopy::new(
            queue.id,
            enqueued_at,
            queue.store_route(),
            attempt,
            blob.to_vec(),
        )?;
        let settings = self.outbox_settings();
        match admission {
            Admission::Acknowledgement => {
                outbox::enqueue_acknowledgement_in(transaction, &settings, &address, &copy)
            }
            Admission::Control | Admission::Message => {
                outbox::enqueue_in(transaction, &settings, &address, &copy)
            }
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
        let now = unix_seconds(self.wall_clock.as_ref()).unwrap_or(0);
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
        let now = unix_seconds(self.wall_clock.as_ref()).unwrap_or(0);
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
        let now = unix_seconds(self.wall_clock.as_ref()).unwrap_or(0);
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

    /// Whether any queued copy of the account `account` exists, from names
    /// alone: the drain skips an account with none before it asks a node.
    pub(crate) fn queues_account(&self, account: &AccountId) -> Result<bool, SdkError> {
        Ok(outbox::queued_accounts(&self.database)?.holds_account(account))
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
        Ok(self.database.transaction(|transaction| {
            self.enqueue_in(transaction, device, queue, admission, blob, queued_at)
        })?)
    }

    /// Prunes the finished records past their retention, in a transaction of
    /// its own.
    pub(crate) fn prune_finished_copies(&self) -> Result<usize, SdkError> {
        let settings = self.outbox_settings();
        let now = unix_seconds(self.wall_clock.as_ref()).unwrap_or(0);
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
