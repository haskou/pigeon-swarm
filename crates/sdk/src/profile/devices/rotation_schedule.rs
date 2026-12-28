// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the mailbox write-key rotation (ADR 0021 section 2.6 holds
//! the setting and the clamp of a clock set back; spec section 4.5.7, decision
//! Q12): the product draw of a deadline and the calls the rotation
//! (`messenger/rotation_run.rs`) takes from a profile: the due rounds, the new
//! write key of a round with its link, the completion, and, read only for a
//! front end that runs no rotation, [`Profile::rotations_not_finished`]. The
//! delay setting (`RotationDelay`), the draw trait and the deadline arithmetic
//! are `pigeon_core::rotation`, the round rules
//! `pigeon_core::rotation::rounds`, the record `pigeon_store::rotation_mark`:
//! each call here reads the record, decides and applies in one transaction.
//! `own_observation::rotation_join` writes the schedule. The clock is the wall
//! clock (`pigeon_platform::clock::WallClock` in a product build) in whole
//! seconds since 1970; one before 1970 is [`CryptoError::ClockBeforeEpoch`]. A
//! failed draw is the error, never a substituted value, unlike
//! `own_recheck/draw.rs` ([`DelayDraw`], ADR 0028 section 2.5.8).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use std::{num::NonZeroU64, sync::PoisonError};

use pigeon_core::rotation::{
    DeadlineError,
    rounds::{self, DueRound, RoundRefusal, RoundTime},
};
pub(in crate::profile) use pigeon_core::rotation::{DelayDraw, RotationDelay as CoreRotationDelay};
use pigeon_crypto::{error::CryptoError, random::uniform::UniformUse};
use pigeon_platform::clock::Clock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    database::Transaction,
    error::{MailboxError, OwnDeviceError, StoreError},
    own_mailboxes::{self, OwnMailbox},
    rotation_mark,
};

pub use self::delay::{RotationDelay, RotationDelayError};
use crate::error::{CryptoCause, SdkError, StoreCause};
use crate::identifiers::NetworkId as SdkNetworkId;
use crate::profile::{
    Profile, capability::Vault, devices::own_observation::own_store_error, wall_clock::unix_seconds,
};

mod delay;

/// A failed deadline as the SDK's error: a failed draw is the crypto error it
/// gave, a deadline that does not fit in whole seconds is the refused deadline
/// of the schedule.
impl From<DeadlineError> for SdkError {
    fn from(error: DeadlineError) -> Self {
        match error {
            DeadlineError::Draw(crypto) => Self::Crypto(CryptoCause(crypto)),
            DeadlineError::Overflow => Self::Store(StoreCause(StoreError::OwnDevice(
                OwnDeviceError::RotationDeadlineInvalid,
            ))),
        }
    }
}

/// The SDK error of a refusal of a rule of the rotation rounds: the error of the
/// record that names it, as the store errors of the own-device records map.
pub(in crate::profile) fn round_refusal(refusal: RoundRefusal) -> SdkError {
    own_store_error(StoreError::from(refusal))
}

/// The registered use of every draw of the rotation delay (ADR 0013 section
/// 3.3 row 32). The draw of a profile and the draw of the new-device draft read
/// this one value, so the two never draw in different domains.
pub(crate) const ROTATION_DELAY_USE: UniformUse = UniformUse::RotationDelay;

/// The product draw: the bounded draw of the hedged generator for the delay
/// before a rotation (ADR 0013 section 3.3 row 32), hedged with the client
/// hedge key of the unlocked profile (section 3.2). It names no random source of
/// its own, and it derives no `Debug`: it holds a borrow of the vault.
pub(in crate::profile) struct HedgedDelayDraw<'a> {
    vault: &'a Vault,
    clock: &'a dyn Clock,
}

impl<'a> HedgedDelayDraw<'a> {
    /// The draw over `vault`; `clock` gives the start time of the hedge
    /// context once per process.
    pub(in crate::profile) const fn new(vault: &'a Vault, clock: &'a dyn Clock) -> Self {
        Self { vault, clock }
    }
}

impl DelayDraw for HedgedDelayDraw<'_> {
    fn below(&self, bound: NonZeroU64) -> Result<u64, CryptoError> {
        self.vault
            .uniform_below(ROTATION_DELAY_USE, bound, self.clock)
    }
}

impl Profile {
    /// Sets the delay before a rotation for the draws that follow (spec section
    /// 4.5.7, Q12). Held in memory, the default at every open; it applies to
    /// new draws only and never moves a stored deadline later (a deadline moves
    /// only earlier, by the clamp of a clock set back).
    pub fn set_rotation_delay(&self, delay: RotationDelay) {
        *self
            .rotation_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = delay.to_core();
    }

    /// The delay a new draw uses.
    #[must_use]
    pub fn rotation_delay(&self) -> RotationDelay {
        RotationDelay::from_core(self.stored_rotation_delay())
    }

    /// The delay a new draw uses, as the rules below hold it.
    pub(in crate::profile) fn stored_rotation_delay(&self) -> CoreRotationDelay {
        // A `Copy` value written in one assignment: a poisoned lock holds a
        // whole value.
        *self
            .rotation_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The rounds of the rotation due now, for the mailboxes this device still
    /// holds: the first call, it sends nothing. One transaction stores the
    /// clock clamp and seals the rounds (a sealed round never takes another
    /// key). A removed device gets none.
    ///
    /// # Errors
    /// `Crypto` (clock before 1970), `OwnRecordInvalid`, `Store`.
    pub(crate) fn due_rotation_rounds(&self) -> Result<Vec<DueRound>, SdkError> {
        let now = unix_seconds(self.wall_clock.as_ref())?;
        let maximum = self.stored_rotation_delay().maximum_seconds();
        let own_key = self.signer.public_key()?;
        self.transact(|transaction| {
            if self
                .own_device_is_removed_in(transaction, &own_key)
                .map_err(own_store_error)?
            {
                return Ok(Vec::new());
            }
            let mailboxes: Vec<NetworkId> =
                own_mailboxes::networks(&self.database).map_err(own_store_error)?;
            let read = rotation_mark::read_in(transaction).map_err(own_store_error)?;
            let (verdict, due) = rounds::due(&read, &mailboxes, RoundTime { now, maximum })
                .map_err(round_refusal)?;
            if let Some(verdict) = verdict {
                rotation_mark::apply_in(transaction, verdict).map_err(own_store_error)?;
            }
            Ok(due)
        })
    }

    /// How many rounds of the rotation are due now, for tests only. The call
    /// seals the due rounds, as `due_rotation_rounds` does, and sends nothing.
    /// A removed device has none.
    ///
    /// # Errors
    /// `Crypto` (clock before 1970), `OwnRecordInvalid`, `Store`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn due_rotation_round_count(&self) -> Result<usize, SdkError> {
        self.due_rotation_rounds().map(|rounds| rounds.len())
    }

    /// The networks in which a rotation of this device's own mailbox is not
    /// finished, in ascending byte order, for a front end: only the network, no
    /// key, id or deadline; only reads. A removed device rotates nothing.
    ///
    /// # Errors
    /// `OwnRecordInvalid`, `Store`.
    pub fn rotations_not_finished(&self) -> Result<Vec<SdkNetworkId>, SdkError> {
        if self.own_device_is_removed()? {
            return Ok(Vec::new());
        }
        let mailboxes = own_mailboxes::networks(&self.database).map_err(own_store_error)?;
        let unfinished =
            rotation_mark::unfinished(&self.database, &mailboxes).map_err(own_store_error)?;
        Ok(unfinished
            .into_iter()
            .map(SdkNetworkId::from_proto)
            .collect())
    }

    /// The last call of the rotation: a node accepted the write key made for the
    /// keys of `round` (spec section 4.5.7). Telling the correspondents and the
    /// other devices is not part of the round: who is still to be told was
    /// written with the new key. The round goes with its link; the others stay.
    /// The handle is consumed: a round completes once.
    ///
    /// # Errors
    /// `Store` with `RotationRoundUnknown` for a round not sealed in the store.
    pub(crate) fn complete_rotation_round(&self, round: DueRound) -> Result<(), SdkError> {
        self.transact(|transaction| {
            let read = rotation_mark::read_in(transaction).map_err(own_store_error)?;
            let verdict = rounds::complete(&read, round).map_err(round_refusal)?;
            rotation_mark::apply_in(transaction, verdict).map_err(own_store_error)
        })
    }

    /// The mailbox of `round` with its new write key, the middle call of the
    /// rotation (spec section 4.5.7; row W5). The link decides, so a restart
    /// never makes a second key: no link rotates, links and writes who is still
    /// to be told in one transaction ([`Profile::rotate_and_arm`]);
    /// a link at or below the stored version reuses the mailbox (ADR 0021
    /// section 2.3), above it is `OwnRecordInvalid`.
    pub(crate) fn round_mailbox(
        &self,
        round: &DueRound,
        clock: &dyn Clock,
    ) -> Result<Option<OwnMailbox>, SdkError> {
        let Some(stored) = self
            .vault
            .mailbox(&self.database, round.network())
            .map_err(own_store_error)?
        else {
            return Ok(None);
        };
        match round.rotated_version() {
            None => {}
            Some(link) if link <= stored.registration_version() => return Ok(Some(stored)),
            Some(_) => {
                return Err(own_store_error(StoreError::OwnDevice(
                    OwnDeviceError::RotationMarkMalformed,
                )));
            }
        }
        let link = |transaction: &Transaction<'_>, version: u64| {
            let read = rotation_mark::read_in(transaction)?;
            let verdict = rounds::link(&read, round, version)?;
            rotation_mark::apply_in(transaction, verdict)
        };
        match self.rotate_and_arm(&stored, clock, link) {
            Ok(rotated) => Ok(Some(rotated)),
            Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged)) => Ok(None),
            Err(other) => Err(own_store_error(other)),
        }
    }
}

#[cfg(test)]
mod tests;
