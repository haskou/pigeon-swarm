// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the rounds of one mailbox, on values only (ADR 0021 section
//! 2.6, "When the rotation runs"; spec section 4.5.7, "Rules of the pending
//! mark"). Reading and writing the record is `rotation_mark.rs`; the draw of a
//! deadline and the clock belong to the caller.
//!
//! - **Join.** A join first applies the clamp below, so no round was written
//!   after `now`. A key learned at `now` then joins the last round only while
//!   that round is unsealed and its deadline is later than `now`; no draw is
//!   made and the round keeps its deadline and its `written_at`. Otherwise the
//!   join seals that round and appends a new one with its own deadline, and
//!   `written_at` of the rounds never goes down.
//! - **Seal.** Sealing is the start of the rotation of a round: a sealed round
//!   never takes a key again, so a clock set back cannot reopen it, and a key
//!   is rotated for only by a rotation that started after it was learned.
//! - **Clamp.** A round whose `written_at` is later than `now` was written by a
//!   clock that has been set back: its deadline becomes at most `now` plus the
//!   maximum of the setting, and `written_at` becomes `now`, so the rotation
//!   is never held off longer than the setting allows. It runs at every join
//!   that has a new key and at every due call, and is stored with them.
//! - **Link.** Once the rotation of a sealed round made its new write key, the
//!   round names the registration version that key reached (at least 2), in
//!   the transaction that made the key. The link is written once: a restart
//!   resumes the round at that version and never makes a second key for it.
//! - **Complete.** The keys of one sealed round become rotated-for and the round
//!   goes, its link with it; any other round stays as it is.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::NetworkId;

use super::record::{KeySet, MailboxSchedule, Round};
use crate::error::{OwnDeviceError, StoreError};

/// A sealed round of a mailbox, taken by [`due_in`](super::due_in): what the
/// rotation of that round covers. It has private fields and only `due_in` makes
/// one, so [`complete_in`](super::complete_in) can only finish a round the store
/// has handed out.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DueRound {
    network: NetworkId,
    keys: KeySet,
    rotated_version: Option<u64>,
}

impl DueRound {
    pub(super) const fn new(network: NetworkId, keys: KeySet) -> Self {
        Self {
            network,
            keys,
            rotated_version: None,
        }
    }

    /// This round with the link the store holds for it (`None` while its
    /// rotation made no key).
    pub(super) fn with_link(self, rotated_version: Option<u64>) -> Self {
        Self {
            rotated_version,
            ..self
        }
    }

    /// The registration version the rotation of this round made the mailbox
    /// reach, once the rotation made its new write key, and `None` while it has
    /// not (spec section 4.5.7; row W5 of section 3.2.1). It is stored with the
    /// round in the transaction that makes the key, so a restart resumes the
    /// round at that version and never makes a second key for it.
    #[must_use]
    pub const fn rotated_version(&self) -> Option<u64> {
        self.rotated_version
    }

    /// The network of the mailbox the rotation is for.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The keys the rotation covers, in ascending byte order.
    pub fn keys(&self) -> impl Iterator<Item = &DeviceAuthPublicKey> {
        self.keys.values()
    }

    pub(super) const fn key_set(&self) -> &KeySet {
        &self.keys
    }
}

impl MailboxSchedule {
    /// Whether the mailbox holds `key`: as rotated for or in any round. Joins
    /// compare keys, never list versions (ADR 0027 section 2.8).
    pub(super) fn knows(&self, key: &DeviceAuthPublicKey) -> bool {
        let bytes = key.serialize();
        self.rotated_for.contains_key(&bytes)
            || self
                .rounds
                .iter()
                .any(|round| round.keys.contains_key(&bytes))
    }

    /// The round a key learned at `now` can still join: the last, if unsealed
    /// and not yet due.
    fn open_round(&mut self, now: u64) -> Option<&mut Round> {
        self.rounds
            .last_mut()
            .filter(|round| !round.sealed && round.deadline > now)
    }

    /// Joins `keys`, none of which the mailbox knows, learned at `now`, after
    /// the clamp of a clock that was set back (`maximum` is the maximum of the
    /// setting). `deadline` draws the deadline of a new round and runs only when
    /// a new round is needed; when it fails the caller discards the schedule
    /// (its transaction rolls back).
    ///
    /// # Errors
    ///
    /// The error of `deadline`, and [`OwnDeviceError::RotationDeadlineInvalid`]
    /// for a deadline that is not later than `now`.
    pub(super) fn join<E: From<StoreError>>(
        &mut self,
        keys: Vec<DeviceAuthPublicKey>,
        (now, maximum): (u64, u64),
        deadline: impl FnOnce() -> Result<u64, E>,
    ) -> Result<(), E> {
        self.clamp(now, maximum);
        if let Some(round) = self.open_round(now) {
            round.insert(keys);
            return Ok(());
        }
        let deadline = deadline()?;
        if deadline <= now {
            return Err(StoreError::OwnDevice(OwnDeviceError::RotationDeadlineInvalid).into());
        }
        if let Some(last) = self.rounds.last_mut() {
            last.sealed = true;
        }
        let mut round = Round {
            written_at: now,
            deadline,
            sealed: false,
            rotated_version: None,
            keys: KeySet::new(),
        };
        round.insert(keys);
        self.rounds.push(round);
        Ok(())
    }

    /// The clamp for a clock that was set back: every round written after
    /// `now` gets `now` as its `written_at` and a deadline of at most `now`
    /// plus `maximum`. Returns whether anything changed.
    pub(super) fn clamp(&mut self, now: u64, maximum: u64) -> bool {
        let latest = now.saturating_add(maximum);
        let mut changed = false;
        for round in self
            .rounds
            .iter_mut()
            .filter(|round| round.written_at > now)
        {
            round.deadline = round.deadline.min(latest);
            round.written_at = now;
            changed = true;
        }
        changed
    }

    /// Seals every round that is due at `now` and returns the keys of every
    /// sealed round. A round sealed earlier and not completed is returned
    /// again: its rotation has started and goes on until it completes.
    pub(super) fn seal_due(&mut self, now: u64) -> Vec<KeySet> {
        self.rounds
            .iter_mut()
            .filter_map(|round| {
                if !round.sealed && round.deadline <= now {
                    round.sealed = true;
                }
                round.sealed.then(|| round.keys.clone())
            })
            .collect()
    }

    /// Completes the sealed round that covers exactly `keys`: they become
    /// rotated for and the round goes.
    ///
    /// # Errors
    ///
    /// [`OwnDeviceError::RotationRoundUnknown`] when no sealed round covers
    /// exactly those keys.
    pub(super) fn complete(&mut self, keys: &KeySet) -> Result<(), StoreError> {
        let position = self.sealed_round(keys)?;
        let round = self.rounds.remove(position);
        self.rotated_for.extend(round.keys);
        Ok(())
    }

    /// The link of the sealed round that covers exactly `keys`: `None` when it
    /// has none or when no sealed round covers them.
    pub(super) fn link_of(&self, keys: &KeySet) -> Option<u64> {
        self.sealed_round(keys)
            .ok()
            .and_then(|position| self.rounds[position].rotated_version)
    }

    /// Links the sealed round that covers exactly `keys` to `version`, the
    /// registration version its rotation reached. The link is written once.
    ///
    /// # Errors
    ///
    /// [`OwnDeviceError::RotationRoundUnknown`] when no sealed round covers
    /// exactly those keys; [`OwnDeviceError::RotationLinkRefused`] for a round
    /// that is linked already or a version below [`MIN_LINKED_VERSION`].
    pub(super) fn link(&mut self, keys: &KeySet, version: u64) -> Result<(), StoreError> {
        let position = self.sealed_round(keys)?;
        let round = &mut self.rounds[position];
        if round.rotated_version.is_some() || version < MIN_LINKED_VERSION {
            return Err(StoreError::OwnDevice(OwnDeviceError::RotationLinkRefused));
        }
        round.rotated_version = Some(version);
        Ok(())
    }

    /// The position of the sealed round that covers exactly `keys`.
    ///
    /// # Errors
    ///
    /// [`OwnDeviceError::RotationRoundUnknown`] when there is none.
    fn sealed_round(&self, keys: &KeySet) -> Result<usize, StoreError> {
        self.rounds
            .iter()
            .position(|round| round.sealed && round.keys == *keys)
            .ok_or(StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown))
    }
}

/// The least version a round can be linked to: the first registration is
/// version 1 (`FIRST_REGISTRATION_VERSION` of the SDK), so the version a
/// rotation reaches is later (spec section 4.5.7). The codec refuses a lower
/// one (`record.rs`).
pub(super) const MIN_LINKED_VERSION: u64 = 2;

impl Round {
    fn insert(&mut self, keys: Vec<DeviceAuthPublicKey>) {
        self.keys
            .extend(keys.into_iter().map(|key| (key.serialize(), key)));
    }
}
