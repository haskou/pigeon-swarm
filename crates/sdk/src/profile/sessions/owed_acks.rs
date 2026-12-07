// SPDX-License-Identifier: AGPL-3.0-only
//! The seen message ids on the receive path and the acknowledgements they owe (ADR 0021 section
//! 2.6.2, "Seen message ids (receiver)"). The rules are `pigeon_core::seen_messages`, the records
//! and their transactions are `pigeon_store::seen_messages`; this module joins them to the profile.
//!
//! - A text that is about to be shown adds its id for its sender account: in the transaction of
//!   its history row, or in a transaction of its own when it has no row. The entry is in the owed
//!   form when the sender is an accepted correspondent (the acknowledgement is not queued yet) and
//!   in the shown form otherwise. An id found present is a duplicate.
//! - An owed entry settles when the acknowledgement is queued (`delivery_ack.rs`), at the commit
//!   that stores a grant of its sender and at a drain: [`Profile::owed_acks`] lists the ones that
//!   can be sent now, in name order. An entry whose sender device no longer holds the key it was
//!   written for is settled with nothing sent.
//! - The expiry sweep runs from a receiver once every receiver of this open has read its mailbox
//!   and its intro queue with nothing new left, then once per [`SWEEP_PERIOD`]: [`SeenSweep`] is
//!   the state of the profile and a [`SweepSeat`] is one receiver's place in it.

use std::sync::{Mutex, MutexGuard, PoisonError};

use pigeon_core::{outbox::MessageId, seen_messages::SWEEP_PERIOD};
use pigeon_crypto::{account::AccountId, identity_records::device_list::RemoteDevice};
use pigeon_store::{
    contacts::held_account_of_claim,
    database::Transaction,
    error::StoreError,
    seen_messages::{
        OwedAck, Seen, insert_owed_in, insert_shown_in, lookup_in, owe_in, owed_accounts_in,
        owed_in, settle_in, sweep,
    },
};

use super::delivery_ack::AckDue;
use crate::profile::{Profile, wall_clock::unix_seconds};

/// The id of a text about to be shown, with the sender device the copy came from.
pub(in crate::profile) struct ShownId<'a> {
    sender: &'a RemoteDevice,
    id: MessageId,
    owed: bool,
}

impl<'a> ShownId<'a> {
    /// The id `id` of a text of `sender`, written owed when `owed` (an acknowledgement of the
    /// copy is still to be queued).
    pub(in crate::profile) const fn new(
        sender: &'a RemoteDevice,
        id: MessageId,
        owed: bool,
    ) -> Self {
        Self { sender, id, owed }
    }
}

/// How the id of a text that is about to be shown stands once its record was tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::profile) enum IdState {
    /// The text has no id: nothing was tried.
    Unnamed,
    /// The id was added.
    Recorded,
    /// The id was in the set already, as this entry: the text is a duplicate.
    Present(Seen),
    /// The id could not be added: the text is shown all the same and nothing is acknowledged.
    Unrecorded,
}

impl Profile {
    /// The unix seconds an entry is first seen at, `None` for a clock before 1970.
    pub(in crate::profile) fn first_seen_now(&self) -> Option<u64> {
        unix_seconds(self.wall_clock.as_ref()).ok()
    }

    /// Adds `entry` in `transaction` at `first_seen`: `None` when it was new, the entry that held
    /// the id when it was not.
    ///
    /// # Errors
    /// [`StoreError::SeenMessage`] with `SeenMessageMalformed` for a stored entry that does not
    /// read back, and the store errors of a write.
    pub(in crate::profile) fn add_shown_id_in(
        transaction: &Transaction<'_>,
        entry: &ShownId<'_>,
        first_seen: u64,
    ) -> Result<Option<Seen>, StoreError> {
        let account = entry.sender.account_id();
        let added = if entry.owed {
            let owed = OwedAck::new(
                first_seen,
                entry.sender.key().device_address_hash(),
                entry.sender.device_id(),
            );
            insert_owed_in(transaction, account, &entry.id, &owed)?
        } else {
            insert_shown_in(transaction, account, &entry.id, first_seen)?
        };
        if added {
            return Ok(None);
        }
        lookup_in(transaction, account, &entry.id)
    }

    /// Adds `entry` in a transaction of its own, for a text that has no history row. A store
    /// that fails is not a reason to withhold the text: it is [`IdState::Unrecorded`].
    pub(in crate::profile) fn record_shown_id(&self, entry: Option<&ShownId<'_>>) -> IdState {
        let Some(entry) = entry else {
            return IdState::Unnamed;
        };
        let Some(first_seen) = self.first_seen_now() else {
            return IdState::Unrecorded;
        };
        let added = self.transact_with::<_, StoreError>(|transaction| {
            Self::add_shown_id_in(transaction, entry, first_seen)
        });
        match added {
            Ok(None) => IdState::Recorded,
            Ok(Some(seen)) => IdState::Present(seen),
            Err(error) => {
                tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the id of a shown message could not be recorded"
                );
                IdState::Unrecorded
            }
        }
    }

    /// Turns the shown entry of (`sender`, `id`) into an owed one: its acknowledgement could not
    /// be queued. A store that fails leaves the entry shown, as it was.
    pub(super) fn owe_ack(&self, sender: &RemoteDevice, id: &MessageId) {
        let owed = self.transact_with::<_, StoreError>(|transaction| {
            owe_in(
                transaction,
                sender.account_id(),
                id,
                sender.key().device_address_hash(),
                sender.device_id(),
            )
        });
        if let Err(error) = owed {
            tracing::warn!(
                error = %pigeon_platform::error_chain::chain_text(&error),
                "an acknowledgement that could not be queued was not recorded as owed"
            );
        }
    }

    /// The acknowledgements that are owed and can be sent now, in the order of the names of their
    /// accounts and ids: of `only` when given, else of every account that holds an owed entry.
    /// Only an accepted correspondent with a stored contact is listed. An entry whose sender
    /// device is no longer the holder of the key it was written for is settled here, with nothing
    /// sent. A store that fails ends the listing with what it has: nothing is lost, the entries
    /// stay owed.
    pub(crate) fn owed_acks(&self, only: Option<&AccountId>) -> Vec<AckDue> {
        let listed = self.try_owed_acks(only);
        listed.unwrap_or_else(|error| {
            tracing::warn!(
                error = %pigeon_platform::error_chain::chain_text(&error),
                "the owed acknowledgements could not be listed"
            );
            Vec::new()
        })
    }

    /// [`Profile::owed_acks`] that stops at the first store error.
    fn try_owed_acks(
        &self,
        only: Option<&AccountId>,
    ) -> Result<Vec<AckDue>, crate::error::SdkError> {
        let mut due = Vec::new();
        for bytes in self.database.transaction(owed_accounts_in)? {
            if only.is_some_and(|only| only.as_bytes() != &bytes) {
                continue;
            }
            let Some(account) = held_account_of_claim(&self.database, &bytes)? else {
                continue;
            };
            if !self.is_accepted_correspondent(&account)? {
                continue;
            }
            let Some(read) = self.read_contact(&account)? else {
                continue;
            };
            for (id, owed) in self
                .database
                .transaction(|transaction| owed_in(transaction, &account))?
            {
                let holder = read
                    .contact
                    .holder_of(owed.device_id())
                    .filter(|holder| holder.key().device_address_hash() == *owed.device_key_hash());
                match holder {
                    Some(holder) => due.push(AckDue::owed(holder, id)),
                    None => {
                        self.database
                            .transaction(|transaction| settle_in(transaction, &account, &id))?;
                    }
                }
            }
        }
        Ok(due)
    }
}

/// The sweep state of one open profile: how many receivers run, how many of them have caught up,
/// and when the last sweep ran. In memory, so every open starts again from "no sweep yet".
#[derive(Default)]
pub(crate) struct SeenSweep {
    state: Mutex<SweepState>,
}

#[derive(Default)]
struct SweepState {
    running: usize,
    caught_up: usize,
    last: Option<u64>,
}

impl SeenSweep {
    /// The place of a receiver that starts running; it leaves the state when dropped.
    pub(crate) fn seat(&self) -> SweepSeat<'_> {
        self.state().running += 1;
        SweepSeat {
            sweep: self,
            caught_up: false,
        }
    }

    /// Whether a sweep is due at `now` (unix seconds): every running receiver has caught up and
    /// no sweep ran in the last [`SWEEP_PERIOD`]; a clock set back counts as due.
    fn due(&self, now: u64) -> bool {
        let state = self.state();
        state.running == state.caught_up
            && state
                .last
                .is_none_or(|last| now < last || now - last >= SWEEP_PERIOD.as_secs())
    }

    /// A sweep ran at `now`.
    fn swept(&self, now: u64) {
        self.state().last = Some(now);
    }

    fn state(&self) -> MutexGuard<'_, SweepState> {
        // Every write is a whole value, so a poisoned lock holds a whole value.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One receiver's place in the [`SeenSweep`] of its profile.
pub(crate) struct SweepSeat<'profile> {
    sweep: &'profile SeenSweep,
    caught_up: bool,
}

impl SweepSeat<'_> {
    /// The receiver has read its mailbox and its intro queue once with nothing new left.
    pub(crate) fn caught_up(&mut self) {
        if !self.caught_up {
            self.caught_up = true;
            self.sweep.state().caught_up += 1;
        }
    }
}

impl Drop for SweepSeat<'_> {
    fn drop(&mut self) {
        let mut state = self.sweep.state();
        state.running = state.running.saturating_sub(1);
        if self.caught_up {
            state.caught_up = state.caught_up.saturating_sub(1);
        }
    }
}

impl Profile {
    /// The sweep state of this open.
    pub(crate) const fn seen_sweep(&self) -> &SeenSweep {
        &self.seen_sweep
    }

    /// Sweeps the expired seen ids when the state of this open says one is due. Never fails the
    /// caller: a store that fails leaves the sweep due.
    pub(crate) fn sweep_seen_ids(&self) {
        let Some(now) = self.first_seen_now() else {
            return;
        };
        if !self.seen_sweep.due(now) {
            return;
        }
        match sweep(&self.database, now) {
            Ok(report) => {
                self.seen_sweep.swept(now);
                tracing::debug!(
                    deleted = report.deleted,
                    chunks = report.chunks,
                    "the expired seen message ids were swept"
                );
            }
            Err(error) => tracing::warn!(
                error = %pigeon_platform::error_chain::chain_text(&error),
                "the expired seen message ids could not be swept"
            ),
        }
    }
}

#[cfg(test)]
impl Profile {
    /// Adds the shown entry (`account`, `id`) first seen at `first_seen`, bypassing the receive
    /// path, to give a sweep something to find.
    pub(crate) fn plant_shown_id_for_a_test(
        &self,
        account: &AccountId,
        id: &MessageId,
        first_seen: u64,
    ) {
        self.database
            .transaction(|transaction| insert_shown_in(transaction, account, id, first_seen))
            .unwrap();
    }

    /// Adds the owed entry (`account`, `id`) for the device `device_id` of a stored contact,
    /// first seen now, as the receive path writes it when an acknowledgement cannot be queued.
    pub(crate) fn plant_owed_id_for_a_test(
        &self,
        account: &AccountId,
        id: &MessageId,
        device_id: pigeon_crypto::device::DeviceId,
    ) {
        let read = self.read_contact(account).unwrap().unwrap();
        let holder = read.contact.holder_of(device_id).unwrap();
        let owed = OwedAck::new(
            self.first_seen_now().unwrap(),
            holder.key().device_address_hash(),
            device_id,
        );
        self.database
            .transaction(|transaction| insert_owed_in(transaction, account, id, &owed))
            .unwrap();
    }

    /// Queues one unsent copy `id` for `device` as of `queued_at` (unix seconds), bypassing the
    /// send path, to give the age limit something to end.
    pub(crate) fn plant_queued_copy_for_a_test(
        &self,
        device: &RemoteDevice,
        id: MessageId,
        queued_at: u64,
    ) {
        use pigeon_core::outbox::attempt::Attempt;
        use pigeon_crypto::session::record::SessionRecordAddress;
        use pigeon_store::outbox::{QueuedCopy, Route, enqueue_in};

        let address = SessionRecordAddress::of(device).unwrap();
        let settings = self.outbox_settings();
        let copy = QueuedCopy::new(
            id,
            queued_at,
            Route::Mailbox { network: vec![1] },
            Attempt::First { history_index: 1 },
            vec![1, 2, 3],
        )
        .unwrap();
        self.database
            .transaction(|transaction| enqueue_in(transaction, &settings, &address, &copy))
            .unwrap();
    }

    /// Whether the set holds the id (`account`, `id`) in either form.
    pub(crate) fn holds_seen_id_for_a_test(&self, account: &AccountId, id: &MessageId) -> bool {
        self.database
            .transaction(|transaction| lookup_in(transaction, account, id))
            .unwrap()
            .is_some()
    }
}

#[cfg(test)]
mod tests;
