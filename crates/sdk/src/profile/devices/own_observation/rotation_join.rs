// SPDX-License-Identifier: AGPL-3.0-only
//! The one commit of an [`ObservedTransition`] (ADR 0027 section 2.8, point 1;
//! ADR 0021 section 2.6, "When the rotation runs"): [`commit_transition`]
//! stores the transition with its notices, then runs the rotation join, inside
//! the caller's transaction. Every commit goes through it.
//!
//! The session rows of each newly revoked key and the grants it gave are
//! deleted first, also by a device whose own key is revoked
//! (`revoked_rows::delete_rows`; ADR 0011 section 2.6, point 6.5). Any failure
//! of the commit or the join rolls everything back, so the next observation of
//! the same list tries again. A device whose own key is revoked writes no
//! schedule. The keys are the newly revoked ones without the own key, decided
//! per mailbox (`pigeon_core::rotation::rounds::join`), so a replayed list draws
//! nothing. One draw per mailbox through [`DelayDraw`] (its failure fails the
//! step), one clock read (a notice time before 1970 reads 0, the schedule
//! refuses it), one compare-and-swap write.

use pigeon_core::{
    outbox::settings::OutboxSettings,
    rotation::rounds::{self, RoundRefusal, RoundTime},
};
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::observation::transition::ObservedTransition,
};
use pigeon_platform::clock::Clock;
use pigeon_store::{
    database::{Database, Transaction},
    error::StoreError,
    own_device_notices::{self, ChangeId},
    own_mailboxes, rotation_mark,
};

use super::own_store_error;
use crate::{
    error::SdkError,
    profile::{
        Profile,
        devices::rotation_schedule::{
            CoreRotationDelay, DelayDraw, HedgedDelayDraw, round_refusal,
        },
        directory::{contact_device_notices::notice_seconds, revoked_rows},
        sessions::device_send::QueueDrop,
        wall_clock::unix_seconds,
    },
};

/// What the step needs besides the transition and its transaction.
pub(crate) struct ScheduleInputs<'a> {
    /// The database of the transaction: the step lists the own mailboxes
    /// through it (one connection, so it sees the writes of the transaction).
    pub(crate) database: &'a Database,
    /// The wall clock of the profile.
    pub(crate) clock: &'a dyn Clock,
    /// The delay setting of the draws.
    pub(crate) delay: CoreRotationDelay,
    /// The outbox settings the queued copies of a revoked key are dropped
    /// with, in the transaction that deletes its session rows.
    pub(crate) outbox: OutboxSettings,
}

/// A failure of the step, which the closure of the store returns to roll back.
struct StepFailure(SdkError);

impl From<StoreError> for StepFailure {
    fn from(error: StoreError) -> Self {
        Self(own_store_error(error))
    }
}

impl From<RoundRefusal> for StepFailure {
    fn from(refusal: RoundRefusal) -> Self {
        Self(round_refusal(refusal))
    }
}

impl From<SdkError> for StepFailure {
    fn from(error: SdkError) -> Self {
        Self(error)
    }
}

/// Commits `transition` with its notices, stamped with the clock of `schedule`,
/// then joins the rotation schedule, inside `transaction`; `draw` gives the
/// delay of each mailbox that needs a round. Returns the change id of the
/// notices, for the event after the commit. Errors: `Crypto` (clock before 1970
/// on a revocation, failed draw), `OwnRecordInvalid`, `Store`.
pub(crate) fn commit_transition(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
    schedule: &ScheduleInputs<'_>,
    draw: &dyn DelayDraw,
) -> Result<Option<ChangeId>, SdkError> {
    let change =
        own_device_notices::commit_in(transaction, transition, notice_seconds(schedule.clock))
            .map_err(own_store_error)?;
    join_in(transaction, transition, schedule, draw)?;
    Ok(change)
}

/// Deletes the rows of the revoked keys and writes the schedule for
/// `transition`.
fn join_in(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
    schedule: &ScheduleInputs<'_>,
    draw: &dyn DelayDraw,
) -> Result<(), SdkError> {
    let queue = QueueDrop::at(schedule.outbox, schedule.clock);
    delete_revoked_rows(transaction, transition, &queue)?;
    let own_key = transition.anchor().own_key();
    if transition.observed().is_revoked(own_key) {
        return Ok(());
    }
    let revoked: Vec<DeviceAuthPublicKey> = transition
        .newly_revoked()
        .iter()
        .map(|(_, key)| *key)
        .filter(|key| key != own_key)
        .collect();
    if revoked.is_empty() {
        return Ok(());
    }
    let now = unix_seconds(schedule.clock)?;
    let mailboxes = own_mailboxes::networks(schedule.database).map_err(own_store_error)?;
    let read = rotation_mark::read_in(transaction).map_err(own_store_error)?;
    let verdict = rounds::join(
        &read,
        &revoked,
        &mailboxes,
        RoundTime {
            now,
            maximum: schedule.delay.maximum_seconds(),
        },
        |_network| {
            Ok::<_, StepFailure>(schedule.delay.deadline(now, draw).map_err(SdkError::from)?)
        },
    )
    .map_err(|StepFailure(error)| error)?;
    if let Some(verdict) = verdict {
        rotation_mark::apply_in(transaction, verdict).map_err(own_store_error)?;
    }
    Ok(())
}

/// Deletes the session rows and the grants of every key `transition` newly
/// revoked, inside `transaction`.
fn delete_revoked_rows(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
    queue: &QueueDrop,
) -> Result<(), SdkError> {
    let keys: Vec<DeviceAuthPublicKey> = transition
        .newly_revoked()
        .iter()
        .map(|(_, key)| *key)
        .collect();
    revoked_rows::delete_rows(
        transaction,
        transition.observed().account_id(),
        &keys,
        queue,
    )
    .map_err(own_store_error)
}

impl Profile {
    /// [`commit_transition`] with the wall clock, the delay setting and the
    /// hedged draw of this profile. Errors: as [`commit_transition`].
    pub(in crate::profile) fn commit_transition_in(
        &self,
        transaction: &Transaction<'_>,
        transition: &ObservedTransition,
    ) -> Result<Option<ChangeId>, SdkError> {
        let schedule = ScheduleInputs {
            database: &self.database,
            clock: self.wall_clock.as_ref(),
            delay: self.stored_rotation_delay(),
            outbox: self.outbox_settings(),
        };
        let draw = HedgedDelayDraw::new(&self.vault, self.wall_clock.as_ref());
        commit_transition(transaction, transition, &schedule, &draw)
    }
}
