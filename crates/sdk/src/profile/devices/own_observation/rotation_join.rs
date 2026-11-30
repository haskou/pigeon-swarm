// SPDX-License-Identifier: AGPL-3.0-only
//! The one commit of an [`ObservedTransition`] (ADR 0027 section 2.8, point 1;
//! ADR 0021 section 2.6, "When the rotation runs"): [`commit_transition`]
//! stores the transition with its notices and then runs the rotation join, in
//! this order, inside the caller's transaction. Every commit goes through it:
//! the observation of a received list, the keep of a gated operation, the
//! baseline of a recovery and the baseline of an activation. The join deletes
//! the rows of the keys the transition newly revoked and writes the rotation
//! schedule.
//!
//! **One clock.** The time of a notice and the schedule both read the clock of
//! the [`ScheduleInputs`]: the wall clock of the profile (the environment clock
//! of an activation). The notice time is display only (ADR 0027 section 2.4),
//! so a clock before 1970 reads as 0 there; the schedule refuses it.
//!
//! **The rows of a revoked own key** (ADR 0011 section 2.6, merge list, point
//! 6.5, for the own account): first, before any of the steps below can return,
//! the session rows of each key the transition newly revoked and the grants it
//! gave are deleted (`revoked_rows::delete_rows`). It is also done by a
//! device whose own key is revoked, so a removed device keeps no row of the key
//! that went with it. A failure rolls the transaction back with the transition,
//! so the revocation and the deletion are stored together or not at all.
//!
//! The join runs after the transition and its notices are committed. Any
//! failure of the commit or of the join (the draw, the clock, a
//! record that does not decode, a cap, a lost compare-and-swap) is returned from
//! the caller's closure, so the transaction rolls back: neither the transition,
//! its notices, the deleted rows nor the schedule is stored, and the next
//! observation of the same list tries again.
//!
//! The schedule steps, in order:
//!
//! 1. A device whose own key the observed set holds as revoked writes nothing:
//!    it is not a remaining device and rotates nothing.
//! 2. The keys are the keys the transition newly revoked, without the own key.
//!    Whether a key is new is decided per mailbox by comparing it with the keys
//!    the mailbox holds (`pigeon_store::rotation_mark`); no list version is read,
//!    so a replayed or stale list whose revoked keys are all known draws nothing.
//! 3. One read of the wall clock, in whole seconds.
//! 4. A mailbox that needs a new round draws its delay, one draw per mailbox, in
//!    the range of the setting, through [`DelayDraw`]: a draw that fails fails
//!    the step. The failure is never replaced with a value of the range.
//! 5. One compare-and-swap write of the schedule.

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
        devices::rotation_schedule::{DelayDraw, HedgedDelayDraw, RotationDelay},
        directory::{contact_device_notices::notice_seconds, revoked_rows},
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
    pub(crate) delay: RotationDelay,
}

/// A failure of the step, which the closure of the store returns to roll back.
struct StepFailure(SdkError);

impl From<StoreError> for StepFailure {
    fn from(error: StoreError) -> Self {
        Self(own_store_error(error))
    }
}

impl From<SdkError> for StepFailure {
    fn from(error: SdkError) -> Self {
        Self(error)
    }
}

/// Commits `transition` with its notices, stamped with the time of the clock of
/// `schedule`, and then joins the rotation schedule, inside `transaction`
/// (module documentation). `draw` gives the delay of each mailbox that needs a
/// round. Returns the change id of the notices raised, for the event after the
/// commit.
///
/// # Errors
///
/// [`SdkError::Crypto`] for a clock before 1970 when the transition revokes a
/// key, or a draw that fails; [`SdkError::OwnRecordInvalid`] for a stored
/// schedule that does not decode; [`SdkError::Store`] otherwise (a cap, a lost
/// compare-and-swap, `SQLite`). The caller returns the error from its closure.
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
/// `transition` (module documentation, steps 1 to 5).
fn join_in(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
    schedule: &ScheduleInputs<'_>,
    draw: &dyn DelayDraw,
) -> Result<(), SdkError> {
    delete_revoked_rows(transaction, transition)?;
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
    rotation_mark::join_in(
        transaction,
        (&revoked, &mailboxes),
        (now, schedule.delay.maximum_seconds()),
        |_network| {
            Ok::<_, StepFailure>(schedule.delay.deadline(now, draw).map_err(SdkError::from)?)
        },
    )
    .map_err(|StepFailure(error)| error)?;
    Ok(())
}

/// Deletes the session rows and the grants of every key `transition` newly
/// revoked, inside `transaction` (module documentation, "The rows of a revoked
/// own key").
fn delete_revoked_rows(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
) -> Result<(), SdkError> {
    let keys: Vec<DeviceAuthPublicKey> = transition
        .newly_revoked()
        .iter()
        .map(|(_, key)| *key)
        .collect();
    revoked_rows::delete_rows(transaction, transition.observed().account_id(), &keys)
        .map_err(own_store_error)
}

impl Profile {
    /// [`commit_transition`] with the wall clock, the delay setting and the
    /// hedged draw of this profile.
    ///
    /// # Errors
    ///
    /// As [`commit_transition`].
    pub(in crate::profile) fn commit_transition_in(
        &self,
        transaction: &Transaction<'_>,
        transition: &ObservedTransition,
    ) -> Result<Option<ChangeId>, SdkError> {
        let schedule = ScheduleInputs {
            database: &self.database,
            clock: self.wall_clock.as_ref(),
            delay: self.rotation_delay(),
        };
        let draw = HedgedDelayDraw::new(&self.root_key, self.wall_clock.as_ref());
        commit_transition(transaction, transition, &schedule, &draw)
    }
}
