// SPDX-License-Identifier: AGPL-3.0-only
//! The seen message ids on the receive path and the acknowledgements they owe (ADR 0021 section
//! 2.6.2, "Seen message ids (receiver)"). The rules are `pigeon_core::seen_messages`, the records
//! and their transactions are `pigeon_store::seen_messages`; this module joins them to the profile.
//!
//! - A text that is about to be shown adds its id and its sender time for its sender account: in
//!   the transaction of its history row, or in a transaction of its own when it has no row. The
//!   entry is always in the owed form, whoever the sender is: no acknowledgement of it was queued
//!   yet, and acceptance, not the carrier, decides whether one is ever sent. It turns into the
//!   shown form when its acknowledgement is queued or when a settle finds its device revoked or
//!   replaced. An id found present is a duplicate, and so is an id the set does not hold whose
//!   sender time the marks of its account cover (an eviction of another handle landed since the
//!   verdict, `seen_verdict.rs`).
//! - An owed entry settles when the acknowledgement is queued (`delivery_ack.rs`), at the commit
//!   that stores a grant of its sender and at a drain: [`Profile::owed_acks`] lists the ones that
//!   can be sent now, in name order: only the entries of an accepted correspondent with a stored
//!   contact. The accounts are the one listing of the accepted correspondents that the grants use
//!   ([`Profile::grantees`]), or the one account that is named, and each has one owed range read:
//!   neither the entries nor the contacts of strangers are read. An entry of any other account
//!   stays owed until it expires or the account is accepted. An entry whose sender device no
//!   longer holds the key it was written for is settled with nothing sent.
//! - The expiry sweep runs from a receiver once every receiver of this open has read its mailbox
//!   and its intro queue with nothing new left, then once per [`SWEEP_PERIOD`]: [`SeenSweep`] is
//!   the state of the profile and a [`SweepSeat`] is one receiver's place in it.

use std::sync::{Mutex, MutexGuard, PoisonError};

use pigeon_core::{outbox::MessageId, seen_messages::SWEEP_PERIOD};
use pigeon_crypto::{account::AccountId, identity_records::device_list::RemoteDevice};
use pigeon_store::{
    database::Transaction,
    error::StoreError,
    seen_messages::{
        Insert, OwedAck, Seen, insert_owed_in, lookup_in, owe_in, owed_in, settle_in, sweep,
    },
};

use super::delivery_ack::AckDue;
use crate::profile::{
    Profile,
    wall_clock::{unix_millis, unix_seconds},
};

/// The id of a text about to be shown, with the sender time of the copy and the sender device it
/// came from.
pub(in crate::profile) struct ShownId<'a> {
    sender: &'a RemoteDevice,
    id: MessageId,
    sender_time_ms: u64,
}

impl<'a> ShownId<'a> {
    /// The id `id` of a text of `sender` that carried the sender time `sender_time_ms` (unix
    /// milliseconds). It is written owed: its acknowledgement is queued later, if at all.
    pub(in crate::profile) const fn new(
        sender: &'a RemoteDevice,
        id: MessageId,
        sender_time_ms: u64,
    ) -> Self {
        Self {
            sender,
            id,
            sender_time_ms,
        }
    }
}

/// What held the id of a text that was about to be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::profile) enum Found {
    /// The set holds the id, in this form.
    Entry(Seen),
    /// The set does not hold the id, and the marks of its sender cover its sender time.
    BelowWatermark,
}

impl Found {
    /// The entry that holds the id, `None` for a copy the marks refuse.
    pub(in crate::profile) const fn entry(&self) -> Option<&Seen> {
        match self {
            Self::Entry(seen) => Some(seen),
            Self::BelowWatermark => None,
        }
    }
}

/// How the id of a text that is about to be shown stands once its record was tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::profile) enum IdState {
    /// The text has no id: nothing was tried.
    Unnamed,
    /// The id was added.
    Recorded,
    /// The id was in the set already, or the marks of its sender cover its sender time: the text
    /// is a duplicate.
    Present(Found),
    /// The id could not be added: the text is shown all the same and nothing is acknowledged.
    Unrecorded,
}

impl Profile {
    /// The unix seconds an entry is first seen at, `None` for a clock before 1970.
    pub(in crate::profile) fn first_seen_now(&self) -> Option<u64> {
        unix_seconds(self.wall_clock.as_ref()).ok()
    }

    /// Adds `entry` in `transaction` at `first_seen`: `None` when it was new, what held the id
    /// when it was not.
    ///
    /// # Errors
    /// [`StoreError::SeenMessage`] with `SeenMessageMalformed` for a stored record that does not
    /// read back, and the store errors of a write.
    pub(in crate::profile) fn add_shown_id_in(
        transaction: &Transaction<'_>,
        entry: &ShownId<'_>,
        first_seen: u64,
    ) -> Result<Option<Found>, StoreError> {
        let account = entry.sender.account_id();
        let owed = OwedAck::new(
            first_seen,
            entry.sender_time_ms,
            entry.sender.key().device_address_hash(),
            entry.sender.device_id(),
        );
        let inserted = insert_owed_in(transaction, account, &entry.id, &owed)?;
        match inserted {
            Insert::Added => Ok(None),
            Insert::AtOrBelowWatermark => Ok(Some(Found::BelowWatermark)),
            Insert::Present => Ok(lookup_in(transaction, account, &entry.id)?.map(Found::Entry)),
        }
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
    /// accounts and ids: of `only` when given, else of every accepted correspondent that holds a
    /// contact ([`Profile::grantees`]). One listing of the correspondent records and one owed range
    /// per account are read; neither the entries nor the contacts of strangers are. An entry whose
    /// sender device is no longer the holder of the key it was written for is settled here, with
    /// nothing sent. An account whose state cannot be read is skipped and its entries stay owed;
    /// the others go on.
    pub(crate) fn owed_acks(&self, only: Option<&AccountId>) -> Vec<AckDue> {
        let accounts = match only {
            Some(only) => vec![*only],
            None => self.accepted_accounts_for_acks(),
        };
        let mut due = Vec::new();
        for account in &accounts {
            match self.owed_acks_of(account) {
                Ok(owed) => due.extend(owed),
                Err(error) => tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the owed acknowledgements of one account could not be listed"
                ),
            }
        }
        due
    }

    /// The accepted correspondents that hold a contact, in the order of the one listing the grants
    /// use; a store that fails leaves the list empty and the entries stay owed.
    fn accepted_accounts_for_acks(&self) -> Vec<AccountId> {
        match self.grantees() {
            Ok(grantees) => grantees.accounts,
            Err(error) => {
                tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the accepted correspondents could not be listed for the owed acknowledgements"
                );
                Vec::new()
            }
        }
    }

    /// The owed acknowledgements of `account`: none for an account that is not an accepted
    /// correspondent with a stored contact.
    ///
    /// # Errors
    /// The store errors of a record that cannot be read, and a clock before 1970.
    fn owed_acks_of(&self, account: &AccountId) -> Result<Vec<AckDue>, crate::error::SdkError> {
        if !self.is_accepted_correspondent(account)? {
            return Ok(Vec::new());
        }
        let Some(read) = self.read_contact(account)? else {
            return Ok(Vec::new());
        };
        let now_ms =
            unix_millis(self.wall_clock.as_ref()).map_err(pigeon_core::error::CoreError::from)?;
        let mut due = Vec::new();
        for (id, owed) in self
            .database
            .transaction(|transaction| owed_in(transaction, account, now_ms))?
        {
            let holder = read
                .contact
                .holder_of(owed.device_id())
                .filter(|holder| holder.key().device_address_hash() == *owed.device_key_hash());
            match holder {
                Some(holder) => due.push(AckDue::owed(holder, id)),
                None => {
                    self.database
                        .transaction(|transaction| settle_in(transaction, account, &id))?;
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
        let Ok(now_ms) = unix_millis(self.wall_clock.as_ref()) else {
            return;
        };
        let now = now_ms / 1_000;
        if !self.seen_sweep.due(now) {
            return;
        }
        match sweep(&self.database, now_ms) {
            Ok(report) => {
                self.seen_sweep.swept(now);
                tracing::debug!(
                    deleted = report.deleted,
                    marks_deleted = report.marks_deleted,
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
    /// Adds the shown entry (`account`, `id`) first seen at `first_seen` (unix seconds) whose
    /// copy carried the sender time `sender_time_ms`, bypassing the receive path, to give a sweep
    /// something to find.
    pub(crate) fn plant_shown_id_for_a_test(
        &self,
        account: &AccountId,
        id: &MessageId,
        (first_seen, sender_time_ms): (u64, u64),
    ) {
        self.database
            .transaction(|transaction| {
                pigeon_store::seen_messages::insert_shown_in(
                    transaction,
                    account,
                    id,
                    first_seen,
                    sender_time_ms,
                )
            })
            .unwrap();
    }

    /// Adds `count` shown entries of `account`, ids numbered from 1 000 000, all first seen at
    /// `first_seen` and carrying the sender time `sender_time_ms`, in one transaction, so a set
    /// reaches a cap without a receive for each entry.
    pub(crate) fn plant_shown_ids_for_a_test(
        &self,
        account: &AccountId,
        count: u32,
        (first_seen, sender_time_ms): (u64, u64),
    ) {
        self.database
            .transaction(|transaction| {
                for number in 0..count {
                    let mut bytes = [0xA5; 16];
                    bytes[..4].copy_from_slice(&(1_000_000 + number).to_be_bytes());
                    pigeon_store::seen_messages::insert_shown_in(
                        transaction,
                        account,
                        &MessageId::from_bytes(bytes),
                        first_seen,
                        sender_time_ms,
                    )?;
                }
                Ok::<_, StoreError>(())
            })
            .unwrap();
    }

    /// The watermark of `account` and the floor, as the verdict reads them.
    pub(crate) fn marks_for_a_test(
        &self,
        account: &AccountId,
    ) -> pigeon_store::seen_messages::Marks {
        self.database
            .transaction(|transaction| pigeon_store::seen_messages::marks_in(transaction, account))
            .unwrap()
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
            unix_millis(self.wall_clock.as_ref()).unwrap(),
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
        use pigeon_core::outbox::{attempt::Attempt, state::Admission};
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
            .transaction(|transaction| {
                enqueue_in(transaction, &settings, &address, &copy, Admission::Message)
            })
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
