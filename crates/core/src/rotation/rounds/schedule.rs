// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule values of one own mailbox and the invariants that make a
//! schedule lawful (ADR 0021 section 2.6, "When the rotation runs"; ADR 0027
//! section 10.1): [`MailboxSchedule`], its [`Round`]s and
//! [`MailboxSchedule::from_parts`], the one home of those invariants. The rules
//! that change a schedule are `super` (`rounds.rs`); the values have no public
//! mutator.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

/// Width of a serialized device authentication public key (type byte `0x05` and
/// the 32-byte coordinate; `DeviceAuthPublicKey::serialize`).
pub const KEY_LEN: usize = 33;

/// The least version a round can be linked to: the first registration is
/// version 1, so the version a rotation reaches is later (spec section 4.5.7).
pub const MIN_LINKED_VERSION: u64 = 2;

/// A set of device keys, ordered by their serialized bytes.
pub type KeySet = BTreeMap<[u8; KEY_LEN], DeviceAuthPublicKey>;

/// Why a schedule is not one that a writer produces:
/// [`MailboxSchedule::from_parts`] refuses it, so one schedule has one encoding
/// in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleMalformed {
    /// The schedule holds no rotated-for key and no round.
    #[error("the schedule holds no key and no round")]
    Empty,
    /// The schedule holds more keys than a device list names
    /// (`MAX_DEVICE_ENTRIES`).
    #[error("the schedule holds more keys than a device list names")]
    TooManyKeys,
    /// A round holds no key.
    #[error("a round holds no key")]
    RoundWithoutKeys,
    /// A round is not written before its deadline.
    #[error("a round is not written before its deadline")]
    RoundNotBeforeDeadline,
    /// A round is linked without being sealed, or to a version below the least.
    #[error("a round is linked without being sealed or to a version below the least")]
    UnlawfulLink,
    /// A round follows a round that is not sealed: only the last round may be
    /// open.
    #[error("a round follows a round that is not sealed")]
    RoundAfterOpenRound,
    /// A round is written before the round that precedes it.
    #[error("the rounds are not in the order they were written")]
    RoundsOutOfOrder,
    /// A key is filed under bytes that are not its serialization: one key has
    /// one entry.
    #[error("a key is filed under bytes that are not its serialization")]
    KeyFiledUnderOtherBytes,
    /// A key is held twice: the sets of a schedule are pairwise disjoint.
    #[error("a key is held twice in a schedule")]
    KeyHeldTwice,
}

/// One round: the keys a rotation is pending for, with the deadline drawn when
/// the round was written. Public data; only the rules of this module change
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round {
    pub(super) written_at: u64,
    pub(super) deadline: u64,
    pub(super) sealed: bool,
    pub(super) rotated_version: Option<u64>,
    pub(super) keys: KeySet,
}

/// The fields of a [`Round`] as a decoder reads them, before
/// [`MailboxSchedule::from_parts`] checks them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundParts {
    /// The wall-clock time the round was written at, in whole seconds.
    pub written_at: u64,
    /// The time the rotation of the round is due, in whole seconds.
    pub deadline: u64,
    /// Whether the rotation of the round has started.
    pub sealed: bool,
    /// The registration version the rotation of the round reached, if linked.
    pub rotated_version: Option<u64>,
    /// The keys the round covers.
    pub keys: KeySet,
}

impl Round {
    /// The wall-clock time the round was written at, in whole seconds.
    #[must_use]
    pub const fn written_at(&self) -> u64 {
        self.written_at
    }

    /// The time the rotation of the round is due, in whole seconds.
    #[must_use]
    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    /// Whether the rotation of the round has started: a sealed round never
    /// takes another key.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// The registration version the rotation of the round reached, `None` while
    /// it has not made its key. Written once, only on a sealed round, at least
    /// [`MIN_LINKED_VERSION`].
    #[must_use]
    pub const fn rotated_version(&self) -> Option<u64> {
        self.rotated_version
    }

    /// The keys the round covers, in ascending byte order.
    pub fn keys(&self) -> impl Iterator<Item = &DeviceAuthPublicKey> {
        self.keys.values()
    }

    /// A round written at `now` that covers `keys`, due at `deadline`.
    pub(super) fn opened(now: u64, deadline: u64, keys: Vec<DeviceAuthPublicKey>) -> Self {
        let mut round = Self {
            written_at: now,
            deadline,
            sealed: false,
            rotated_version: None,
            keys: KeySet::new(),
        };
        round.insert(keys);
        round
    }

    pub(super) fn insert(&mut self, keys: Vec<DeviceAuthPublicKey>) {
        self.keys
            .extend(keys.into_iter().map(|key| (key.serialize(), key)));
    }

    fn check(&self) -> Result<(), ScheduleMalformed> {
        if self.keys.is_empty() {
            return Err(ScheduleMalformed::RoundWithoutKeys);
        }
        if self.written_at >= self.deadline {
            return Err(ScheduleMalformed::RoundNotBeforeDeadline);
        }
        let lawful_link = self
            .rotated_version
            .is_none_or(|version| self.sealed && version >= MIN_LINKED_VERSION);
        if lawful_link {
            Ok(())
        } else {
            Err(ScheduleMalformed::UnlawfulLink)
        }
    }
}

impl From<RoundParts> for Round {
    fn from(parts: RoundParts) -> Self {
        Self {
            written_at: parts.written_at,
            deadline: parts.deadline,
            sealed: parts.sealed,
            rotated_version: parts.rotated_version,
            keys: parts.keys,
        }
    }
}

/// The schedule of one own mailbox: which keys a rotation was done for, and the
/// rounds that wait for their deadline. Public data. Never empty, and no public
/// mutator: the rules of this module make the next schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxSchedule {
    pub(super) rotated_for: KeySet,
    pub(super) rounds: Vec<Round>,
}

impl MailboxSchedule {
    /// The schedule of `rotated_for` (the keys a rotation has been done for)
    /// and `rounds` (the rounds not completed yet, in the order they were
    /// written).
    ///
    /// # Errors
    ///
    /// The [`ScheduleMalformed`] of the first check that fails: 1 the schedule
    /// holds a key or a round, 2 at most `MAX_DEVICE_ENTRIES` keys in all, 3
    /// per round a key, a time of writing before its deadline and a lawful link
    /// (sealed, version at least [`MIN_LINKED_VERSION`]), 4 only the last round
    /// open and the rounds in the order they were written, 5 every key filed
    /// under its own serialization and the sets pairwise disjoint.
    pub fn from_parts(
        rotated_for: KeySet,
        rounds: Vec<RoundParts>,
    ) -> Result<Self, ScheduleMalformed> {
        Self {
            rotated_for,
            rounds: rounds.into_iter().map(Round::from).collect(),
        }
        .checked()
    }

    /// The keys a rotation has been done for, in ascending byte order.
    pub fn rotated_for(&self) -> impl Iterator<Item = &DeviceAuthPublicKey> {
        self.rotated_for.values()
    }

    /// Whether a rotation has been done for `key`.
    #[must_use]
    pub fn is_rotated_for(&self, key: &DeviceAuthPublicKey) -> bool {
        self.rotated_for.contains_key(&key.serialize())
    }

    /// The rounds that are not completed, in the order they were written.
    #[must_use]
    pub fn rounds(&self) -> &[Round] {
        &self.rounds
    }

    /// How many keys the mailbox holds, in its rounds and as rotated for.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.rotated_for.len()
            + self
                .rounds
                .iter()
                .map(|round| round.keys.len())
                .sum::<usize>()
    }

    /// This schedule if it holds the invariants of
    /// [`MailboxSchedule::from_parts`].
    pub(super) fn checked(self) -> Result<Self, ScheduleMalformed> {
        if self.rotated_for.is_empty() && self.rounds.is_empty() {
            return Err(ScheduleMalformed::Empty);
        }
        if self.key_count() > MAX_DEVICE_ENTRIES {
            return Err(ScheduleMalformed::TooManyKeys);
        }
        self.rounds.iter().try_for_each(Round::check)?;
        for pair in self.rounds.windows(2) {
            if let [earlier, later] = pair {
                if !earlier.sealed {
                    return Err(ScheduleMalformed::RoundAfterOpenRound);
                }
                if earlier.written_at > later.written_at {
                    return Err(ScheduleMalformed::RoundsOutOfOrder);
                }
            }
        }
        let mut seen = BTreeSet::new();
        let entries = self
            .rotated_for
            .iter()
            .chain(self.rounds.iter().flat_map(|round| round.keys.iter()));
        for (bytes, key) in entries {
            if key.serialize() != *bytes {
                return Err(ScheduleMalformed::KeyFiledUnderOtherBytes);
            }
            if !seen.insert(bytes) {
                return Err(ScheduleMalformed::KeyHeldTwice);
            }
        }
        Ok(self)
    }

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

    /// The clamp for a clock that was set back: every round written after `now`
    /// gets `now` as its time of writing and a deadline of at most `now` plus
    /// `maximum`.
    pub(super) fn clamp(&mut self, now: u64, maximum: u64) {
        let latest = now.saturating_add(maximum);
        for round in self
            .rounds
            .iter_mut()
            .filter(|round| round.written_at > now)
        {
            round.deadline = round.deadline.min(latest);
            round.written_at = now;
        }
    }

    /// Seals every round that is due at `now`; whether any round was sealed by
    /// this call.
    pub(super) fn seal_due(&mut self, now: u64) -> bool {
        let mut sealed_any = false;
        for round in self
            .rounds
            .iter_mut()
            .filter(|round| !round.sealed && round.deadline <= now)
        {
            round.sealed = true;
            sealed_any = true;
        }
        sealed_any
    }

    /// The position of the sealed round that covers exactly `keys`.
    pub(super) fn sealed_position(&self, keys: &KeySet) -> Option<usize> {
        self.rounds
            .iter()
            .position(|round| round.sealed && round.keys == *keys)
    }

    /// A schedule that holds nothing yet: the start of the join into a mailbox
    /// that has none. It is never a result; every rule returns a schedule that
    /// [`MailboxSchedule::checked`] passed.
    pub(super) const fn blank() -> Self {
        Self {
            rotated_for: KeySet::new(),
            rounds: Vec::new(),
        }
    }
}
