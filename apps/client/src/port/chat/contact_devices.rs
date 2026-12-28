// SPDX-License-Identifier: AGPL-3.0-only
//! The changes of the devices of a contact that the person did not see yet.
//!
//! The account library lists them, at most one of each kind, and ends one only
//! by the very value it listed. That value stays with the backend: the UI gets a
//! number for it ([`DeviceLineId`]) and hands the number back. A backend holds
//! the values of one list at a time, so a number of an earlier list ends nothing.

use super::{AccountKey, PortFuture};

/// The number of a listed change. Only a backend (and a test double) makes one,
/// and it gives none twice in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceLineId(u64);

impl DeviceLineId {
    /// The number `number`.
    #[must_use]
    pub(crate) const fn new(number: u64) -> Self {
        Self(number)
    }
}

/// What happened to the devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceLineKind {
    /// They were removed from the account of the contact.
    Removed,
    /// They were added to it.
    Added,
}

/// The change of one kind that the person did not see yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceLine {
    /// Its number.
    pub id: DeviceLineId,
    /// What happened.
    pub kind: DeviceLineKind,
    /// How many devices it counts.
    pub count: u32,
    /// When this device saw the last of them, in seconds since 1970, UTC;
    /// `None` when it does not know.
    pub seen_unix_s: Option<u64>,
}

/// Why the changes were not read. It never stands for an empty list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceLinesFault {
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    NotRead,
}

/// The change was not ended: it is listed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotEnded;

/// What the shell asks about the devices of a contact.
pub trait ContactDevicesPort {
    /// The changes of the devices of `account` that the person did not see yet,
    /// as this device keeps them: at most one of each kind, the removed devices
    /// first. No node is asked. The numbers of the list before it end nothing
    /// from now on.
    fn contact_devices(
        &self,
        account: AccountKey,
    ) -> PortFuture<Result<Vec<DeviceLine>, DeviceLinesFault>>;

    /// The person saw the change `line`: it ends, with the devices it counts and
    /// no other. Whatever it comes to, every number of the last list is used up,
    /// so the changes are listed again before the next one ends.
    fn end_contact_devices(&self, line: DeviceLineId) -> PortFuture<Result<(), NotEnded>>;
}
