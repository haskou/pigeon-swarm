// SPDX-License-Identifier: AGPL-3.0-only
//! The notices about the own devices: what the account library noticed about
//! the devices of the account, until the person says whether they made it.
//!
//! A notice comes from the profile alone and asks no node. It carries a kind,
//! a fingerprint, a count and the time this device saw the change, and nothing
//! else: no name of a device, and nothing about who made the change. An answer
//! is stored on this device and is final.

use std::sync::Arc;
use std::time::Duration;

use super::devices::DeviceFingerprintText;
use super::first_run::PortFuture;

/// The change an answer is about, for as long as the account is open. Only a
/// backend makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnChangeId(u64);

impl OwnChangeId {
    /// The change with the number `number` of its backend.
    #[must_use]
    pub(crate) const fn new(number: u64) -> Self {
        Self(number)
    }
}

/// What a part of a change is, the worst first: the order in which the parts
/// of a change are shown and in which one change comes before another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OwnChangeKind {
    /// This device was removed from the account.
    ThisDeviceRemoved,
    /// Another device may take the place of this one.
    ThisDeviceDisplaced,
    /// There are more changes than this device can list.
    ObservationFull,
    /// A device was added.
    DeviceAdded,
    /// One device, or a count of them, was added and removed again.
    DeviceAddedAndRemoved,
    /// Another device was removed.
    SiblingRemoved,
}

impl OwnChangeKind {
    /// Whether the change is about this device itself: it was removed, or it
    /// may lose its place.
    #[must_use]
    pub const fn hits_this_device(self) -> bool {
        match self {
            Self::ThisDeviceRemoved | Self::ThisDeviceDisplaced => true,
            Self::ObservationFull
            | Self::DeviceAdded
            | Self::DeviceAddedAndRemoved
            | Self::SiblingRemoved => false,
        }
    }
}

/// One part of a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangePart {
    /// What it is.
    pub kind: OwnChangeKind,
    /// The fingerprint of the device key it names. `None` for a part that
    /// names none.
    pub fingerprint: Option<DeviceFingerprintText>,
    /// How many devices it stands for, for a part that is only a count.
    pub count: Option<u32>,
    /// When this device saw it, in seconds of Unix time.
    pub seen_unix_s: u64,
}

/// One change of the own devices: every part this device saw in one step. It
/// takes one answer, which is for all of its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnChange {
    id: OwnChangeId,
    parts: Arc<[ChangePart]>,
}

impl OwnChange {
    /// The change `id` with `parts`, put in the order of [`OwnChangeKind`];
    /// parts of one kind stay in the order given. `None` for no part: there is
    /// nothing to ask about.
    #[must_use]
    pub(crate) fn new(id: OwnChangeId, mut parts: Vec<ChangePart>) -> Option<Self> {
        if parts.is_empty() {
            return None;
        }
        parts.sort_by_key(|part| part.kind);
        Some(Self {
            id,
            parts: parts.into(),
        })
    }

    /// The change an answer names.
    #[must_use]
    pub const fn id(&self) -> OwnChangeId {
        self.id
    }

    /// Its parts, the worst first.
    #[must_use]
    pub fn parts(&self) -> &[ChangePart] {
        &self.parts
    }

    /// The kind of its worst part.
    #[must_use]
    pub fn worst(&self) -> Option<OwnChangeKind> {
        self.parts.first().map(|part| part.kind)
    }
}

/// The profile could not be read. It is never the same as an empty list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotRead;

/// What could not be read right after the password: the account stays closed
/// until it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// Whether this device belongs to the account.
    State,
    /// The notices about the devices.
    Notices,
}

/// Whether this device belongs to the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThisDevice {
    /// It is a device of the account.
    InAccount,
    /// It was removed from the account.
    Removed,
}

/// One read of the profile. Each half has a fault of its own, so a list that
/// cannot be read does not hide that this device was removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnChanges {
    /// Whether this device belongs to the account.
    pub this_device: Result<ThisDevice, NotRead>,
    /// The changes that wait for an answer.
    pub changes: Result<Vec<OwnChange>, NotRead>,
}

impl OwnChanges {
    /// What a backend says when it cannot read anything.
    pub const NOT_READ: Self = Self {
        this_device: Err(NotRead),
        changes: Err(NotRead),
    };
}

/// What the person says about a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnAnswer {
    /// They made it.
    Mine,
    /// They did not make it.
    NotMine,
}

/// Why an answer was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerFault {
    /// The profile did not take it: the change still waits.
    NotSaved,
    /// The change does not wait any more. The list says what does.
    Gone,
}

/// What the notices need of the account backend, from the unlock until the
/// account is closed.
pub trait NoticesBackend {
    /// The state of this device and the changes that wait, read now.
    fn own_changes(&self) -> PortFuture<OwnChanges>;

    /// Waits for the next change of the list and reads it; `None` once the
    /// account is closed. The first call after an unlock reads at once, so a
    /// change between the unlock and this call is not lost.
    fn next_changes(&self) -> PortFuture<Option<OwnChanges>>;

    /// Stores the answer for `change`. It is final.
    fn answer_change(
        &self,
        change: OwnChangeId,
        answer: OwnAnswer,
    ) -> PortFuture<Result<(), AnswerFault>>;

    /// Resolves after `time`: the wait before a notice takes an answer.
    fn pause(&self, time: Duration) -> PortFuture<()>;
}

#[cfg(test)]
mod tests;
