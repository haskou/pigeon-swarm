// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the mailbox write-key rotation in the SDK (ADR 0021 section
//! 2.6, "When the rotation runs", holds the setting and the clamp of a clock
//! set back; spec section 4.5.7, decision Q12): the product draw of a deadline
//! and the calls the rotation (`messenger/rotation_run.rs`) takes from a
//! profile: the due rounds, the new write key of a round with its link, the
//! completion, and, read only for a front end that runs no rotation,
//! [`Profile::rotations_not_finished`]. The delay setting (`RotationDelay`),
//! the trait of the draw and the arithmetic of one deadline are
//! `pigeon_core::rotation`; rules and record: `pigeon_store::rotation_mark`;
//! the schedule is written by `own_observation::rotation_join`. The clock is
//! the wall clock (`pigeon_platform::clock::WallClock` in a product build) in
//! whole seconds since 1970; one before 1970 is
//! [`CryptoError::ClockBeforeEpoch`]. A failed draw is the error, never a
//! substituted value, unlike the draw of `own_recheck/draw.rs` (see
//! [`DelayDraw`]; ADR 0028 section 2.5.8).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use std::{num::NonZeroU64, sync::PoisonError};

use pigeon_core::rotation::DeadlineError;
pub(in crate::profile) use pigeon_core::rotation::{DelayDraw, RotationDelay};
use pigeon_crypto::{
    error::CryptoError,
    local_protection::RootKey,
    random::uniform::{UniformUse, uniform_below},
};
use pigeon_platform::clock::Clock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{MailboxError, OwnDeviceError, StoreError},
    own_device_notices,
    own_mailboxes::{self, OwnMailbox},
    rotation_mark::{self, DueRound},
};

use crate::profile::{
    Profile, devices::own_observation::own_store_error, wall_clock::unix_seconds,
};
use crate::{error::SdkError, mailbox_vault};

/// A failed deadline as the SDK's error: a failed draw is the crypto error it
/// gave, a deadline that does not fit in whole seconds is the refused deadline
/// of the schedule.
impl From<DeadlineError> for SdkError {
    fn from(error: DeadlineError) -> Self {
        match error {
            DeadlineError::Draw(crypto) => Self::Crypto(crypto),
            DeadlineError::Overflow => Self::Store(StoreError::OwnDevice(
                OwnDeviceError::RotationDeadlineInvalid,
            )),
        }
    }
}

/// The product draw: the bounded draw of the hedged generator for the delay
/// before a rotation (ADR 0013 section 3.3 row 32), hedged with the client
/// hedge key of the unlocked profile (section 3.2). It names no random source of
/// its own, and it derives no `Debug`: it holds a borrow of the root key.
pub(crate) struct HedgedDelayDraw<'a> {
    root_key: &'a RootKey,
    clock: &'a dyn Clock,
}

impl<'a> HedgedDelayDraw<'a> {
    /// The draw over `root_key`; `clock` gives the start time of the hedge
    /// context once per process.
    pub(crate) const fn new(root_key: &'a RootKey, clock: &'a dyn Clock) -> Self {
        Self { root_key, clock }
    }
}

impl DelayDraw for HedgedDelayDraw<'_> {
    fn below(&self, bound: NonZeroU64) -> Result<u64, CryptoError> {
        uniform_below(UniformUse::RotationDelay, bound, self.root_key, self.clock)
    }
}

impl Profile {
    /// Sets the delay before a rotation for the draws that follow (spec section
    /// 4.5.7, Q12). It is held in memory and is the default at every open; it
    /// applies to new draws only and never moves a stored deadline later (a
    /// stored deadline moves only earlier, by the clamp of a clock that was set
    /// back). A pair that [`RotationDelay::new`] refused never gets here, so the
    /// profile stays on its current value.
    pub fn set_rotation_delay(&self, delay: RotationDelay) {
        *self
            .rotation_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = delay;
    }

    /// The delay a new draw uses.
    #[must_use]
    pub fn rotation_delay(&self) -> RotationDelay {
        // A `Copy` value written in one assignment: a poisoned lock holds a
        // whole value.
        *self
            .rotation_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The rounds of the rotation that are due now, for the mailboxes this
    /// device still holds, with the keys each covers: the first call of the
    /// rotation. It sends nothing and registers nothing.
    ///
    /// In one transaction it stores the clamp of a clock that was set back, then
    /// seals the rounds that are due, which is the start of their rotation (a
    /// sealed round never takes another key). A round returned and not
    /// completed is returned again at the next call. A device whose own key the
    /// observed set holds as revoked gets nothing: it is not a remaining device.
    ///
    /// # Errors
    ///
    /// [`SdkError::Crypto`] for a clock before 1970; [`SdkError::OwnRecordInvalid`]
    /// for a stored schedule or observed set that does not decode;
    /// [`SdkError::Store`] otherwise.
    pub fn due_rotation_rounds(&self) -> Result<Vec<DueRound>, SdkError> {
        let now = unix_seconds(self.wall_clock.as_ref())?;
        let maximum = self.rotation_delay().maximum_seconds();
        let own_key = self.device.auth_key().public_key()?;
        self.transact(|transaction| {
            let observed = own_device_notices::load_observed_set_in(transaction, &self.account_id)
                .map_err(own_store_error)?;
            if observed.is_revoked(&own_key) {
                return Ok(Vec::new());
            }
            let mailboxes: Vec<NetworkId> =
                own_mailboxes::networks(&self.database).map_err(own_store_error)?;
            rotation_mark::due_in(transaction, &mailboxes, (now, maximum)).map_err(own_store_error)
        })
    }

    /// The networks in which a rotation of this device's own mailbox is not
    /// finished: the mailbox is held and the schedule still holds a round,
    /// pending or sealed, in ascending byte order. It is what a front end shows
    /// ("the mailbox rotation continues at the next run") where no run is
    /// going, and it names only the network: no key, no mailbox id, no
    /// version and no deadline.
    ///
    /// It only reads. [`Profile::due_rotation_rounds`] stores the clamp of a
    /// clock that was set back and seals the rounds that are due, which starts
    /// their rotation; this call reads no clock, seals nothing, and commits no
    /// transaction, so a call changes neither the store nor what the next
    /// call of [`Profile::due_rotation_rounds`] answers. A removed device (its
    /// own key revoked in the observed set, `ObservedSet::is_revoked`)
    /// rotates nothing and gets an empty list, as it gets no due round.
    ///
    /// # Errors
    ///
    /// [`SdkError::OwnRecordInvalid`] for a stored schedule or observed set that
    /// does not decode; [`SdkError::Store`] otherwise.
    pub fn rotations_not_finished(&self) -> Result<Vec<NetworkId>, SdkError> {
        if self.own_device_is_removed()? {
            return Ok(Vec::new());
        }
        let mailboxes = own_mailboxes::networks(&self.database).map_err(own_store_error)?;
        rotation_mark::unfinished(&self.database, &mailboxes).map_err(own_store_error)
    }

    /// The completion of a round: the last call of the rotation, once it has
    /// rotated the write key of the mailbox for the keys of `round` and the
    /// grant queue took the grant-only messages (spec section 4.5.7). They
    /// become rotated for and the round goes with its link; the other rounds
    /// stay.
    ///
    /// # Errors
    ///
    /// [`SdkError::Store`] with [`OwnDeviceError::RotationRoundUnknown`] for a
    /// round that is not sealed in the store (already completed, or never
    /// handed out as due).
    pub fn complete_rotation_round(&self, round: &DueRound) -> Result<(), SdkError> {
        rotation_mark::complete(&self.database, round).map_err(own_store_error)
    }

    /// The mailbox of `round` with the new write key of the round, the middle
    /// call of the rotation (spec section 4.5.7; row W5 of section 3.2.1). The
    /// link of the round decides, so a restart never makes a second key:
    ///
    /// - no link: the stored mailbox moves to the next registration version
    ///   with a new write key and the round is linked to that version, in one
    ///   transaction (`mailbox_vault::rotate_mailbox_for_round`);
    /// - a link at or below the stored version: an earlier run made the key
    ///   (a refused registration may have moved the mailbox one version further
    ///   since, ADR 0021 section 2.3), so the stored mailbox is the one;
    /// - a link above the stored version: the two records disagree, which the
    ///   one transaction never writes. Nothing is rotated.
    ///
    /// `None` when the device holds no mailbox in the network of the round, or
    /// when another handle moved the mailbox between the read and the write:
    /// the round stays due and the next run takes it up.
    ///
    /// # Errors
    ///
    /// [`SdkError::OwnRecordInvalid`] for a link above the stored version and
    /// for a stored schedule that does not decode; [`SdkError::Store`] with
    /// [`OwnDeviceError::RotationRoundUnknown`] or
    /// [`OwnDeviceError::RotationLinkRefused`] for a round the store does not
    /// hold sealed and unlinked, and the other store errors. Nothing is
    /// written then.
    pub(crate) fn round_mailbox(
        &self,
        round: &DueRound,
        clock: &dyn Clock,
    ) -> Result<Option<OwnMailbox>, SdkError> {
        let Some(stored) =
            mailbox_vault::load_mailbox(&self.database, &self.root_key, round.network())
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
        match mailbox_vault::rotate_mailbox_for_round(
            &self.database,
            &self.root_key,
            (&stored, round),
            clock,
        ) {
            Ok(rotated) => Ok(Some(rotated)),
            Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged)) => Ok(None),
            Err(other) => Err(own_store_error(other)),
        }
    }
}

#[cfg(test)]
mod tests;
