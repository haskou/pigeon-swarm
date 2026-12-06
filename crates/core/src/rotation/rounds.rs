// SPDX-License-Identifier: AGPL-3.0-only
//! The rounds of the mailbox write-key rotation: the schedule values and the
//! pure rules over them (ADR 0021 section 2.6, "When the rotation runs"; spec
//! section 4.5.7 and rows W1 to W8 of section 3.2.1; ADR 0028 sections 2.2 and
//! 2.6). [`join`] (a revocation learned), [`due`] (the clamp of a clock set
//! back and the seal), [`link`] and [`complete`] each read a [`RoundRead`] and
//! return the one write token, [`RoundVerdict`], or nothing when nothing
//! changes; the store applies it as a compare-and-swap against the bytes it
//! carries. A [`DueRound`] is the handle of a sealed round: only [`due`] makes
//! one, [`link`] reads it and [`complete`] consumes it.
//!
//! [`MailboxSchedule::from_parts`] is the one home of the invariants of a
//! schedule; every schedule a rule writes goes through its checks. The checks
//! of a rule run in a fixed order, cheap first: join 1 no new key, 2 the
//! mailbox cap, 3 per mailbox in ascending order the clamp, the open round or
//! the draw, the deadline, the schedule invariants, 4 the record cap
//! (`MAX_NETWORKS`) over the networks read and the subjects; link and complete
//! 1 the sealed round is in the read, 2 the link. The clock, the draw and the
//! layout of the record are the caller's.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::{MAX_NETWORKS, NetworkId};

pub use self::schedule::{
    KEY_LEN, KeySet, MIN_LINKED_VERSION, MailboxSchedule, Round, RoundParts, ScheduleMalformed,
};

mod schedule;

/// A sealed round of a mailbox, taken by [`due`]: what the rotation of that
/// round covers. Private fields, no public constructor, no `Default`, `Clone`
/// or `Deserialize`: only [`due`] makes one, so [`link`] and [`complete`] work
/// on rounds the rules handed out, and [`complete`] takes it by value so a
/// round completes once. It carries no record bytes: each step decides against
/// the record read in its own transaction.
#[derive(Debug, PartialEq, Eq)]
pub struct DueRound {
    network: NetworkId,
    keys: KeySet,
    rotated_version: Option<u64>,
}

impl DueRound {
    fn of(network: &NetworkId, round: &Round) -> Self {
        Self {
            network: network.clone(),
            keys: round.keys.clone(),
            rotated_version: round.rotated_version,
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
}

/// The bytes of the record and the schedules they decode to: one value, so a
/// caller cannot pair bytes with other schedules. They agree when the decoder
/// that made the pair is the layout of the store ([`RoundRead::stored`]).
struct Stored {
    bytes: Vec<u8>,
    schedules: BTreeMap<NetworkId, MailboxSchedule>,
}

/// What the store holds when a verdict is decided: the bytes of the whole
/// record and the schedule of every network in it, or no record. Public data.
pub struct RoundRead {
    stored: Option<Stored>,
}

/// The length of the bytes and the number of networks, never the bytes, a key
/// or a network id: a debug line must not write a record of up to 3.5 MiB.
impl fmt::Debug for RoundRead {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RoundRead")
            .field("bytes_len", &self.stored.as_ref().map(|s| s.bytes.len()))
            .field("networks", &self.networks().count())
            .finish()
    }
}

impl RoundRead {
    /// The read of a store that holds no record.
    #[must_use]
    pub const fn absent() -> Self {
        Self { stored: None }
    }

    /// The read of the record `bytes`: its schedules are what `decode` makes of
    /// those bytes. The pair agrees only when `decode` is the layout of the
    /// store: a decoder that lies is a deliberate write of the caller, which no
    /// type here can refuse.
    ///
    /// # Errors
    ///
    /// What `decode` refuses.
    pub fn stored<E>(
        bytes: Vec<u8>,
        decode: impl FnOnce(&[u8]) -> Result<BTreeMap<NetworkId, MailboxSchedule>, E>,
    ) -> Result<Self, E> {
        let schedules = decode(&bytes)?;
        Ok(Self {
            stored: Some(Stored { bytes, schedules }),
        })
    }

    /// The schedule of the mailbox in `network`, if the record holds one.
    #[must_use]
    pub fn schedule(&self, network: &NetworkId) -> Option<&MailboxSchedule> {
        self.stored
            .as_ref()
            .and_then(|stored| stored.schedules.get(network))
    }

    /// The networks that have a schedule, in ascending byte order.
    pub fn networks(&self) -> impl Iterator<Item = &NetworkId> {
        self.schedules().map(|(network, _)| network)
    }

    fn schedules(&self) -> impl Iterator<Item = (&NetworkId, &MailboxSchedule)> {
        self.stored
            .iter()
            .flat_map(|stored| stored.schedules.iter())
    }
}

/// Why no verdict was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoundRefusal {
    /// More mailboxes than networks an identity lists, or more keys in one
    /// mailbox than a device list names.
    #[error("the rotation schedule is full")]
    Full,
    /// The drawn deadline is not later than now.
    #[error("the deadline is not later than now")]
    DeadlineInvalid,
    /// The mailbox holds no sealed round that covers exactly the keys of the
    /// round.
    #[error("no sealed round covers those keys")]
    Unknown,
    /// The round is linked already (the first link stays) or the version is
    /// below the least.
    #[error("the round is linked already or the version is below the least")]
    LinkRefused,
    /// The rule would make a schedule that no writer produces.
    #[error("the rule would make a schedule that no writer produces")]
    Malformed(#[source] ScheduleMalformed),
}

impl From<ScheduleMalformed> for RoundRefusal {
    fn from(error: ScheduleMalformed) -> Self {
        match error {
            ScheduleMalformed::TooManyKeys => Self::Full,
            ScheduleMalformed::Empty
            | ScheduleMalformed::RoundWithoutKeys
            | ScheduleMalformed::RoundNotBeforeDeadline
            | ScheduleMalformed::UnlawfulLink
            | ScheduleMalformed::RoundAfterOpenRound
            | ScheduleMalformed::RoundsOutOfOrder
            | ScheduleMalformed::KeyFiledUnderOtherBytes
            | ScheduleMalformed::KeyHeldTwice => Self::Malformed(error),
        }
    }
}

/// What a verdict does to the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// Newly revoked keys join the rounds of the mailboxes.
    Join,
    /// Rounds written after now are clamped (a clock set back); no round is
    /// sealed.
    Clamp,
    /// Rounds that are due are sealed, with the clamp of the same call.
    Seal,
    /// A sealed round is linked to the version its rotation reached.
    Link,
    /// A sealed round completes: its keys become rotated for.
    Complete,
}

/// The decision of [`join`], [`due`], [`link`] or [`complete`]: the one token
/// the store applies, as a compare-and-swap against the bytes of the whole
/// record it was decided from, replacing only the schedules of its subjects.
///
/// The subjects are exactly the networks whose schedule it changes. Private
/// fields, no public constructor, no `Default`, `Clone` or `Deserialize`,
/// consumed by the store: one decision writes at most once.
#[must_use = "a verdict is applied by the store or dropped; it decides nothing by itself"]
pub struct RoundVerdict {
    read: Option<Vec<u8>>,
    transition: Transition,
    next: BTreeMap<NetworkId, MailboxSchedule>,
}

impl RoundVerdict {
    /// The verdict of `transition` that gives each network of `next` its
    /// schedule; `None` when `next` is empty: no change gives no verdict.
    fn decided(
        read: &RoundRead,
        transition: Transition,
        next: BTreeMap<NetworkId, MailboxSchedule>,
    ) -> Option<Self> {
        (!next.is_empty()).then(|| Self {
            read: read.stored.as_ref().map(|stored| stored.bytes.clone()),
            transition,
            next,
        })
    }

    /// The verdict of `transition` that gives `network` the schedule `next`.
    fn of_one(
        read: &RoundRead,
        transition: Transition,
        network: &NetworkId,
        next: MailboxSchedule,
    ) -> Self {
        Self {
            read: read.stored.as_ref().map(|stored| stored.bytes.clone()),
            transition,
            next: BTreeMap::from([(network.clone(), next)]),
        }
    }

    /// The networks whose schedule the verdict changes, in ascending byte
    /// order.
    pub fn subjects(&self) -> impl Iterator<Item = &NetworkId> {
        self.next.keys()
    }

    /// The bytes of the whole record the verdict was decided from (`None`: the
    /// record was absent); the store writes only while the record still holds
    /// them.
    #[must_use]
    pub fn read_bytes(&self) -> Option<&[u8]> {
        self.read.as_deref()
    }

    /// What the verdict does.
    #[must_use]
    pub const fn transition(&self) -> Transition {
        self.transition
    }

    /// The schedule to write for each subject, in ascending byte order of the
    /// network.
    pub fn next_schedules(&self) -> impl Iterator<Item = (&NetworkId, &MailboxSchedule)> {
        self.next.iter()
    }
}

/// The length of the bytes read, the transition and the number of subjects,
/// never the bytes, a key or a network id: the same rule as [`RoundRead`].
impl fmt::Debug for RoundVerdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RoundVerdict")
            .field("read_len", &self.read.as_ref().map(Vec::len))
            .field("transition", &self.transition)
            .field("subjects", &self.next.len())
            .finish()
    }
}

/// Joins the keys of a revocation into the schedule of every mailbox in
/// `mailboxes`, learned at `time.now` (see [`RoundTime`]), decided inside the
/// transaction that commits the observed transition they come from (ADR 0027
/// section 2.8).
///
/// `revoked` holds the keys the transition newly revoked, without the own key.
/// A mailbox that already holds a key (as rotated for or in a round) takes
/// nothing for it, so a replayed list, or a list whose keys are all known,
/// gives no verdict. A mailbox with a new key first gets the clamp of a clock
/// that was set back, so no round is appended before one written earlier; it
/// then joins the key into its open round with no draw, or, when it has none,
/// seals the last round and starts a new one: `deadline_of` is called once for
/// that mailbox, in ascending network order, and returns the deadline of the
/// new round as a time in whole seconds.
///
/// # Errors
///
/// The error of `deadline_of`; [`RoundRefusal::DeadlineInvalid`] for a deadline
/// that is not later than `time.now`; [`RoundRefusal::Full`] for more than
/// `MAX_NETWORKS` mailboxes or more than `MAX_DEVICE_ENTRIES` keys in one;
/// [`RoundRefusal::Malformed`] for a clamp that would leave a round with no
/// time before its deadline (a `time.maximum` of 0).
pub fn join<E: From<RoundRefusal>>(
    read: &RoundRead,
    revoked: &[DeviceAuthPublicKey],
    mailboxes: &[NetworkId],
    time: RoundTime,
    mut deadline_of: impl FnMut(&NetworkId) -> Result<u64, E>,
) -> Result<Option<RoundVerdict>, E> {
    if revoked.is_empty() {
        return Ok(None);
    }
    let networks: BTreeSet<&NetworkId> = mailboxes.iter().collect();
    if networks.len() > MAX_NETWORKS {
        return Err(RoundRefusal::Full.into());
    }
    let mut next = BTreeMap::new();
    for network in networks {
        let before = read.schedule(network);
        let fresh: Vec<DeviceAuthPublicKey> = revoked
            .iter()
            .filter(|key| !before.is_some_and(|schedule| schedule.knows(key)))
            .copied()
            .collect();
        if fresh.is_empty() {
            continue;
        }
        let schedule = joined(before, fresh, time, || deadline_of(network))?;
        next.insert(network.clone(), schedule);
    }
    let held: BTreeSet<&NetworkId> = read.networks().chain(next.keys()).collect();
    if held.len() > MAX_NETWORKS {
        return Err(RoundRefusal::Full.into());
    }
    Ok(RoundVerdict::decided(read, Transition::Join, next))
}

/// The schedule of `before` (none: a mailbox with no schedule) that takes the
/// new keys `fresh` at `time.now` after the clamp. `deadline` draws the
/// deadline of a new round and runs only when a new round is needed.
fn joined<E: From<RoundRefusal>>(
    before: Option<&MailboxSchedule>,
    fresh: Vec<DeviceAuthPublicKey>,
    time: RoundTime,
    deadline: impl FnOnce() -> Result<u64, E>,
) -> Result<MailboxSchedule, E> {
    let RoundTime { now, maximum } = time;
    let mut schedule = before.cloned().unwrap_or_else(MailboxSchedule::blank);
    schedule.clamp(now, maximum);
    // The one round a key can still join: the last, if unsealed and not yet
    // due.
    let open = schedule
        .rounds
        .last_mut()
        .filter(|round| !round.sealed && round.deadline > now);
    if let Some(round) = open {
        round.insert(fresh);
    } else {
        let deadline = deadline()?;
        if deadline <= now {
            return Err(RoundRefusal::DeadlineInvalid.into());
        }
        if let Some(last) = schedule.rounds.last_mut() {
            last.sealed = true;
        }
        schedule.rounds.push(Round::opened(now, deadline, fresh));
    }
    schedule
        .checked()
        .map_err(|error| RoundRefusal::from(error).into())
}

/// The time [`join`] and [`due`] decide at: `now` (whole seconds) and the
/// `maximum` delay of a rotation (whole seconds) that clamps every deadline.
/// Two numbers of one type, so a call names which is which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundTime {
    /// The time of the call.
    pub now: u64,
    /// The longest delay a rotation may take from `now`.
    pub maximum: u64,
}

/// The rounds due at `time.now` (see [`RoundTime`]) for the mailboxes in
/// `mailboxes` (the networks that still hold an own mailbox): every round of
/// those mailboxes that is sealed, as a [`DueRound`], and the verdict that
/// stores what this call decided.
///
/// First the clamp: every round written after `time.now` (a clock set back), in
/// every mailbox of the record, also one that no longer holds an own mailbox,
/// gets `time.now` as its time of writing and a deadline of at most
/// `time.now + time.maximum`. Then the rounds whose deadline is not later than
/// `time.now` are sealed, which is the start of their rotation: a sealed round
/// never takes another key. A round sealed by an earlier call and not completed
/// is returned again. The handles are for the caller to use only after the
/// verdict was applied: the rounds are sealed in the store from then on, and
/// [`link`] and [`complete`] refuse a handle whose seal was not stored.
///
/// # Errors
///
/// [`RoundRefusal::Malformed`] for a clamp that would leave a round with no
/// time before its deadline (a `time.maximum` of 0).
pub fn due(
    read: &RoundRead,
    mailboxes: &[NetworkId],
    time: RoundTime,
) -> Result<(Option<RoundVerdict>, Vec<DueRound>), RoundRefusal> {
    let RoundTime { now, maximum } = time;
    let mut next = BTreeMap::new();
    let mut handles = Vec::new();
    let mut sealed_any = false;
    for (network, before) in read.schedules() {
        let mut after = before.clone();
        after.clamp(now, maximum);
        if mailboxes.contains(network) {
            sealed_any |= after.seal_due(now);
            let sealed = after.rounds.iter().filter(|round| round.sealed);
            handles.extend(sealed.map(|round| DueRound::of(network, round)));
        }
        if after != *before {
            next.insert(network.clone(), after.checked()?);
        }
    }
    let transition = if sealed_any {
        Transition::Seal
    } else {
        Transition::Clamp
    };
    Ok((RoundVerdict::decided(read, transition, next), handles))
}

/// Links the sealed `round` to the registration `version` its rotation reached,
/// decided inside the transaction that makes the new write key (spec section
/// 4.5.7; row W5 of section 3.2.1), so [`DueRound::rotated_version`] gives it
/// back at every later call and a restart never makes a second key for the
/// round.
///
/// # Errors
///
/// [`RoundRefusal::Unknown`] when the mailbox has no sealed round that covers
/// exactly the keys of `round` (one already completed, or whose seal was not
/// stored); [`RoundRefusal::LinkRefused`] for a round that is linked already
/// (the first link stays) or a version below [`MIN_LINKED_VERSION`].
pub fn link(
    read: &RoundRead,
    round: &DueRound,
    version: u64,
) -> Result<RoundVerdict, RoundRefusal> {
    let mut schedule = read
        .schedule(&round.network)
        .ok_or(RoundRefusal::Unknown)?
        .clone();
    let position = schedule
        .sealed_position(&round.keys)
        .ok_or(RoundRefusal::Unknown)?;
    let target = schedule
        .rounds
        .get_mut(position)
        .ok_or(RoundRefusal::Unknown)?;
    if target.rotated_version.is_some() || version < MIN_LINKED_VERSION {
        return Err(RoundRefusal::LinkRefused);
    }
    target.rotated_version = Some(version);
    let schedule = schedule.checked()?;
    Ok(RoundVerdict::of_one(
        read,
        Transition::Link,
        &round.network,
        schedule,
    ))
}

/// Completes `round`: its keys become rotated for and the round goes, its link
/// with it. The handle is consumed, so one round completes once.
///
/// # Errors
///
/// [`RoundRefusal::Unknown`] when the mailbox has no sealed round that covers
/// exactly the keys of `round` (one already completed, or whose seal was not
/// stored).
#[expect(
    clippy::needless_pass_by_value,
    reason = "the handle is consumed so one round completes once (tests/verdict_ui)"
)]
pub fn complete(read: &RoundRead, round: DueRound) -> Result<RoundVerdict, RoundRefusal> {
    let mut schedule = read
        .schedule(&round.network)
        .ok_or(RoundRefusal::Unknown)?
        .clone();
    let position = schedule
        .sealed_position(&round.keys)
        .ok_or(RoundRefusal::Unknown)?;
    let done = schedule.rounds.remove(position);
    schedule.rotated_for.extend(done.keys);
    let schedule = schedule.checked()?;
    Ok(RoundVerdict::of_one(
        read,
        Transition::Complete,
        &round.network,
        schedule,
    ))
}

#[cfg(test)]
mod tests;
