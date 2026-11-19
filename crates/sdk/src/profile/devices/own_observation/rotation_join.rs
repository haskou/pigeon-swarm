// SPDX-License-Identifier: AGPL-3.0-only
//! The one step that runs in the transaction of an observation after the
//! transition and its notices are committed (ADR 0027 section 2.8, point 1; ADR
//! 0021 section 2.6, "When the rotation runs"), for every commit of an
//! [`ObservedTransition`]: the observation of a received list, the keep of a
//! gated operation, the baseline of a recovery and the baseline of an
//! activation. It deletes the rows of the keys the transition newly revoked
//! and writes the rotation schedule.
//!
//! **The rows of a revoked own key** (ADR 0011 section 2.6, merge list, point
//! 6.5, for the own account): first, before any of the steps below can return,
//! the session rows of each key the transition newly revoked and the grants it
//! gave are deleted (`revoked::delete_rows`). It is also done by a
//! device whose own key is revoked, so a removed device keeps no row of the key
//! that went with it. A failure rolls the transaction back with the transition,
//! so the revocation and the deletion are stored together or not at all.
//!
//! It runs inside the caller's transaction, after the transition and its
//! notices are committed. Any failure of the step (the draw, the clock, a
//! record that does not decode, a cap, a lost compare-and-swap) is returned from
//! the caller's closure, so the transaction rolls back: neither the transition
//! nor the schedule is stored, and the next observation of the same list
//! tries again.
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
    identity_records::device_list::observation::{
        observed_set::ObservedKeyState, transition::ObservedTransition,
    },
};
use pigeon_platform::clock::Clock;
use pigeon_store::{
    database::{Database, Transaction},
    error::StoreError,
    own_mailboxes, rotation_mark,
};

use super::own_store_error;
use crate::{
    error::SdkError,
    profile::{
        Profile,
        devices::rotation_schedule::{DelayDraw, HedgedDelayDraw, RotationDelay, unix_seconds},
        sessions::revoked,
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

/// Writes the schedule for `transition`, inside `transaction`. `draw` gives the
/// delay of each mailbox that needs a round.
///
/// # Errors
///
/// [`SdkError::Crypto`] for a clock before 1970 or a draw that fails;
/// [`SdkError::OwnRecordInvalid`] for a stored schedule that does not decode;
/// [`SdkError::Store`] otherwise (a cap, a lost compare-and-swap, `SQLite`). The
/// caller returns the error from its closure.
pub(crate) fn join_in(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
    schedule: &ScheduleInputs<'_>,
    draw: &dyn DelayDraw,
) -> Result<(), SdkError> {
    delete_revoked_rows(transaction, transition)?;
    let own_key = transition.anchor().own_key();
    let own_key_revoked = transition
        .observed()
        .status(own_key)
        .map(|(_, state)| state)
        == Some(ObservedKeyState::Revoked);
    if own_key_revoked {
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
        |_network| Ok::<_, StepFailure>(schedule.delay.deadline(now, draw)?),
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
    revoked::delete_rows(transaction, transition.observed().account_id(), &keys)
        .map_err(own_store_error)
}

impl Profile {
    /// Writes the schedule for `transition` in `transaction` (see the module
    /// documentation), with the wall clock, the delay setting and the hedged
    /// draw of this profile.
    ///
    /// # Errors
    ///
    /// As [`join_in`].
    pub(in crate::profile) fn join_rotation_in(
        &self,
        transaction: &Transaction<'_>,
        transition: &ObservedTransition,
    ) -> Result<(), SdkError> {
        let schedule = ScheduleInputs {
            database: &self.database,
            clock: self.wall_clock.as_ref(),
            delay: self.rotation_delay(),
        };
        let draw = HedgedDelayDraw::new(&self.root_key, self.wall_clock.as_ref());
        join_in(transaction, transition, &schedule, &draw)
    }
}
