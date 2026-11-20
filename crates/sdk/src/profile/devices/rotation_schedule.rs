// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the mailbox write-key rotation in the SDK (ADR 0021 section
//! 2.6, "When the rotation runs"; spec section 4.5.7, decision Q12): the delay
//! setting, the draw of a deadline, and the three calls the rotation
//! (`messenger/rotation_run.rs`) takes from a profile: the due rounds, the new
//! write key of a round with its link, and the completion. A fourth call only
//! reads, for a front end that runs no rotation: the networks whose rotation is
//! not finished ([`Profile::rotations_not_finished`]). The rules and the record are in
//! `pigeon_store::rotation_mark`; the step that writes the schedule in the
//! transaction of an observation is `own_observation::rotation_join`.
//!
//! # The setting
//!
//! The delay is uniform over a pair of bounds in whole seconds, the default 1 h
//! to 48 h ([`RotationDelay::default`]). A user may narrow it, never widen or
//! collapse it: [`RotationDelay::new`] refuses a minimum below 1 h, a maximum
//! above 48 h and a span below 1 h, and a refused pair leaves the profile on its
//! current value. A change applies to new draws only; a stored deadline moves
//! only earlier, by the clamp of a clock that was set back. No bound is written
//! anywhere else.
//!
//! # The clock
//!
//! The schedule reads the wall clock of the environment the profile was opened
//! in, whole seconds since 1970, and refuses a clock before 1970
//! ([`CryptoError::ClockBeforeEpoch`]): it never reads 0. A product build can
//! only have the real clock (`pigeon_platform::clock::WallClock`).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use std::{num::NonZeroU64, sync::PoisonError, time::UNIX_EPOCH};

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
use thiserror::Error;

use crate::profile::{Profile, devices::own_observation::own_store_error};
use crate::{error::SdkError, mailbox_vault};

/// The least the minimum of the delay may be: 1 h, in whole seconds (spec
/// section 4.5.7, Q12).
const FLOOR_SECONDS: u64 = 3_600;
/// The most the maximum of the delay may be: 48 h, in whole seconds (Q12).
const CEILING_SECONDS: u64 = 172_800;
/// The least the maximum must be above the minimum: 1 h (spec section 4.5.7).
const MINIMUM_SPAN_SECONDS: u64 = 3_600;

/// Why a pair of bounds is not a [`RotationDelay`] (spec section 4.5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RotationDelayError {
    /// The minimum is below 1 h.
    #[error("the minimum delay is below one hour")]
    BelowFloor,
    /// The maximum is above 48 h.
    #[error("the maximum delay is above 48 hours")]
    AboveCeiling,
    /// The maximum is not at least one hour above the minimum: this covers a
    /// maximum equal to the minimum or below it.
    #[error("the maximum delay is not at least one hour above the minimum")]
    SpanTooNarrow,
}

/// The pair of bounds of the delay before a rotation, in whole seconds (decision
/// Q12, spec section 4.5.7): the delay of one mailbox is drawn uniformly from
/// `minimum..=maximum`, so the registrations of one device in several networks
/// are not simultaneous.
///
/// The bounds are validated when the value is made, so every value holds
/// `1 h <= minimum`, `maximum <= 48 h` and `maximum - minimum >= 1 h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationDelay {
    minimum_seconds: u64,
    maximum_seconds: u64,
}

impl RotationDelay {
    /// The pair `(minimum_seconds, maximum_seconds)`.
    ///
    /// # Errors
    ///
    /// [`RotationDelayError::BelowFloor`] for a minimum below 1 h,
    /// [`RotationDelayError::AboveCeiling`] for a maximum above 48 h,
    /// [`RotationDelayError::SpanTooNarrow`] for a maximum less than one hour
    /// above the minimum (also one equal to it, or below it). The first of
    /// these that applies is returned.
    pub const fn new(
        minimum_seconds: u64,
        maximum_seconds: u64,
    ) -> Result<Self, RotationDelayError> {
        if minimum_seconds < FLOOR_SECONDS {
            return Err(RotationDelayError::BelowFloor);
        }
        if maximum_seconds > CEILING_SECONDS {
            return Err(RotationDelayError::AboveCeiling);
        }
        match maximum_seconds.checked_sub(minimum_seconds) {
            Some(span) if span >= MINIMUM_SPAN_SECONDS => Ok(Self {
                minimum_seconds,
                maximum_seconds,
            }),
            _ => Err(RotationDelayError::SpanTooNarrow),
        }
    }

    /// The least delay, in whole seconds.
    #[must_use]
    pub const fn minimum_seconds(&self) -> u64 {
        self.minimum_seconds
    }

    /// The greatest delay, in whole seconds.
    #[must_use]
    pub const fn maximum_seconds(&self) -> u64 {
        self.maximum_seconds
    }

    /// How many values the delay can take, which is the bound of one draw above
    /// the minimum: `maximum - minimum + 1`, both bounds included.
    fn draw_bound(&self) -> NonZeroU64 {
        NonZeroU64::MIN.saturating_add(self.maximum_seconds.saturating_sub(self.minimum_seconds))
    }

    /// The deadline of a round written at `now`: `now` plus the minimum plus
    /// `offset`, a value below [`RotationDelay::draw_bound`] that `draw` gave.
    pub(in crate::profile) fn deadline(
        &self,
        now: u64,
        draw: &dyn DelayDraw,
    ) -> Result<u64, SdkError> {
        let offset = draw.below(self.draw_bound())?;
        self.minimum_seconds
            .checked_add(offset)
            .and_then(|delay| now.checked_add(delay))
            .ok_or(SdkError::Store(StoreError::OwnDevice(
                OwnDeviceError::RotationDeadlineInvalid,
            )))
    }
}

/// The range of the delay of Q12: 1 h to 48 h.
impl Default for RotationDelay {
    fn default() -> Self {
        Self {
            minimum_seconds: FLOOR_SECONDS,
            maximum_seconds: CEILING_SECONDS,
        }
    }
}

/// The draw of a whole number below a bound, which can fail. The one product
/// implementation is [`HedgedDelayDraw`]; a test passes its own, scripted.
pub(crate) trait DelayDraw {
    /// A whole number in `0..bound`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] or [`CryptoError::Internal`] when the
    /// hedged generator cannot give a value. A caller never replaces a failed
    /// draw with a value of its own: a delay shorter than the setting allows is
    /// not an answer.
    fn below(&self, bound: NonZeroU64) -> Result<u64, CryptoError>;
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

/// The time on `clock` in whole seconds since 1970.
///
/// # Errors
///
/// [`CryptoError::ClockBeforeEpoch`] for a clock before 1970: never 0.
pub(crate) fn unix_seconds(clock: &dyn Clock) -> Result<u64, CryptoError> {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| CryptoError::ClockBeforeEpoch)
}

impl Profile {
    /// Sets the delay before a rotation for the draws that follow (spec section
    /// 4.5.7, Q12). It is held in memory and is the default at every open; it
    /// applies to new draws only and never moves a stored deadline later.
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
    /// rotation (PS-808). It sends nothing and registers nothing.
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
