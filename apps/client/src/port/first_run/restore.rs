// SPDX-License-Identifier: AGPL-3.0-only
//! What the restore of an account asks of the backend: why a typed recovery
//! seed was not taken, what the node said about its account, and how the
//! restore ended.
//!
//! A restore that failed says two things apart: why ([`RestoreFault`]), from
//! the error of the account library, and what is left on this computer
//! ([`RestoreLeft`]), from the folder. Neither is told from the other.
//!
//! No type here holds a seed or a character of one. A refusal names a place or
//! the number of a group, and keeps both out of every debug print: they are
//! facts about the seed.

use std::fmt;

use super::{CharacterPlace, NodeAddress, NodeRefusal, ProfileStart, Tier, UnlockFault};
use crate::port::deletion::DeletionEnd;

/// Why a typed recovery seed was not taken. It was read on this computer only:
/// no node was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedProblem {
    /// It has fewer characters than a seed.
    TooShort,
    /// The character at this place, with spaces and dashes counted, is none a
    /// seed can have.
    Character(CharacterPlace),
    /// It has more characters than a seed with its check letters.
    TooLong,
    /// It has more characters than a seed without its check letters and fewer
    /// than one with them.
    BetweenForms,
    /// The check letter of these groups does not fit.
    Groups(GroupPlaces),
    /// Anything else, and a worker that ended.
    Unclassified,
}

/// The groups of a typed seed whose check letter does not fit, by their
/// numbers from 1, in the order the account library gave them.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupPlaces(Vec<usize>);

impl GroupPlaces {
    /// The groups `numbers`, counted from 1.
    #[must_use]
    pub const fn new(numbers: Vec<usize>) -> Self {
        Self(numbers)
    }

    /// The numbers, counted from 1.
    #[must_use]
    pub fn numbers(&self) -> &[usize] {
        &self.0
    }
}

impl fmt::Debug for GroupPlaces {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GroupPlaces(..)")
    }
}

/// What the one node that was asked said about the account of a seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// It has the account, and the records it served verify under the keys of
    /// the seed.
    Found,
    /// It has no account for the seed. Another node may have it.
    NoAccount,
}

/// Why the node gave no answer about the account. Nothing was made on this
/// computer, and the seed is still held: the same one can be looked for again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindFault {
    /// The node did not answer.
    Unreachable,
    /// The address was refused before any dial.
    AddressRefused,
    /// The node answered and refused.
    Refused,
    /// The node has the identity of the account and not its device list.
    DeviceListMissing,
    /// A record the node served does not verify under the keys of the seed.
    RecordsRefused,
    /// Anything else: no seed is held, and a worker that ended.
    Unclassified,
}

/// How a restore ended when it did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreEnd {
    /// The account is on this device, and the node lists the device. The
    /// protection is the one the new profile names.
    Restored(Tier),
    /// The restore that had stopped in the folder could not go on, and the
    /// folder holds nothing of it any more. A new one can start.
    Removed(RemovedBecause),
    /// Nothing was deleted, and the restore that had stopped can be given up:
    /// the person is asked, and [`FirstRunBackend::give_up`] is the answer that
    /// deletes. The account that was found stays held until then.
    ///
    /// [`FirstRunBackend::give_up`]: super::FirstRunBackend::give_up
    CanGiveUp(GiveUp),
}

/// What the question before a restore is given up says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GiveUp {
    /// Why it can be given up.
    pub cause: GiveUpCause,
    /// How many contacts go with it. The messages are not counted.
    pub contacts: u64,
}

/// Why a restore that stopped can be given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiveUpCause {
    /// The list of devices of the node proves that this device was removed from
    /// the account. Nothing is sent.
    DeviceRemoved,
    /// The node refused the last step for good. The step is sent once more; only
    /// after the same refusal this device is taken out of the account.
    Stuck,
}

/// Why a restore was not given up, or not all of it is gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GiveUpFault {
    /// The password was not confirmed, for this cause. Nothing was deleted, and
    /// the question can be answered again.
    Refused(UnlockFault),
    /// The restore is kept, as after a restore that did not end. The seed is
    /// used up.
    Failed(RestoreFailure),
    /// The deletion began, and this is how it ended.
    Ended(DeletionEnd),
}

/// Why the node of a restore was not saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreNodeFault {
    /// The folder takes no restore any more: this is what it holds now. Nothing
    /// was written.
    Folder(ProfileStart),
    /// The save was refused, as for every other node.
    Node(NodeRefusal),
}

/// Why a restore that had stopped was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovedBecause {
    /// It had sent nothing to a node.
    NothingWasSent,
    /// The key of this device was removed from the account.
    KeyRevoked,
    /// The person deleted it, and nothing of it is left.
    Deleted,
    /// The person gave it up. The folder holds nothing of it; whether its entry
    /// in the key store is gone is not known.
    GivenUp,
}

/// A restore that failed: why, and what it left on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreFailure {
    /// Why.
    pub fault: RestoreFault,
    /// What the folder holds.
    pub left: RestoreLeft,
}

impl RestoreFailure {
    /// A restore whose end is not known: the worker ended. It counts as one
    /// that is kept.
    pub const UNKNOWN: Self = Self {
        fault: RestoreFault::Unclassified,
        left: RestoreLeft::Kept,
    };
}

/// What a restore that failed left in the folder. Only a folder that was read
/// and holds nothing of it is [`RestoreLeft::Nothing`]: every doubt is
/// [`RestoreLeft::Kept`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreLeft {
    /// Nothing of the restore.
    Nothing,
    /// A part of the account, or something that could not be read. The restore
    /// can be finished with the seed and the password of the profile.
    Kept,
}

/// Why a restore did not end. It never says what is left on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreFault {
    /// The devices of the account changed while this one was added.
    DevicesChanged,
    /// The node did not take the new list of devices.
    ListNotTaken,
    /// The list of devices that the node serves does not show this device, and
    /// does not prove that it was removed: the node can have an older list.
    DeviceNotListed,
    /// The list of devices that the node serves proves that this device was
    /// removed from the account. The restore can never end.
    DeviceRemoved,
    /// The profile holds a removal of this device that the node does not show.
    /// Another node can, unless that removal never reached one.
    RemovalNotShown,
    /// An account was made in the folder in the meantime. It was not touched.
    ProfileExists,
    /// Another process has this profile open.
    OpenElsewhere,
    /// The seed is of another account than the one the folder holds a part of.
    OtherAccount,
    /// The node refuses the last step for good, and the restore can be given up.
    Stuck,
    /// The node refuses the last step for good, for a cause that lets nobody
    /// give the restore up.
    LastStepRefused,
    /// The last step was signed for another node, and only that one can take it
    /// for now.
    OtherNode {
        /// The address of that node.
        node: NodeAddress,
        /// In how many hours another node can take it, rounded up and at least
        /// 1.
        hours: u64,
    },
    /// Not enough memory for the key derivation.
    Memory,
    /// The key store of the system cannot answer now.
    KeyStoreTemporary,
    /// The key store of the system cannot be used for this profile.
    KeyStoreUnusable,
    /// The folder holds the leftover of a profile that was never made whole.
    NoProfile,
    /// The node, as a lookup names it.
    Node(FindFault),
    /// Anything else, and a worker that ended.
    Unclassified,
}
