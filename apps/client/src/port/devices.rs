// SPDX-License-Identifier: AGPL-3.0-only
//! The devices of the own account, as the account library lists them.
//!
//! A row carries what the library knows of a device key and no more: its short
//! fingerprint, its state, whether it is the key of this device, and the name
//! that the person gave it. The library gives a device no date of linking and
//! no time of last use, so a row has none. The key itself never crosses the
//! port: only the text of its fingerprint, which is public and meant to be
//! compared by eye, and a number that stands for the key ([`OwnDeviceId`]).
//!
//! The name is private: only this device keeps it. A type that holds one here
//! has no `Debug`, or one that leaves the rows out.
//!
//! With the rows comes why the removal of a device is not finished
//! ([`RemovalWait`]): the cause and nothing else, so no time, no count and no
//! network reach the screen.

use std::fmt;

use crate::port::chat::{LocalNameText, NameFault};

/// The short fingerprint of a device key, as the account library writes it:
/// four groups of four symbols apart by a dash. Public data. Only a backend
/// makes one; the client never formats a fingerprint itself, and never matches
/// or indexes devices by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFingerprintText(String);

impl DeviceFingerprintText {
    /// The fingerprint `text`, as the account library gave it.
    #[must_use]
    pub(crate) const fn new(text: String) -> Self {
        Self(text)
    }

    /// The fingerprint as text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// The number that stands for one device key of the own account: the UI hands it
/// back to name the device. Only a backend (and a test double) makes one. It
/// says nothing about the key, and it is never drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnDeviceId(u64);

impl OwnDeviceId {
    /// The device numbered `number`.
    #[must_use]
    pub(crate) const fn new(number: u64) -> Self {
        Self(number)
    }
}

/// What a device key of the account is, in the words of the account library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    /// Listed, not revoked, and the key that holds its device id.
    Active,
    /// Listed and not revoked, but another key holds its device id.
    Standby,
    /// Revoked.
    Revoked,
    /// Revoked, and it is the key of this device.
    Removed,
}

/// One device key of the own account. It carries the name of the device, so it
/// cannot be printed.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceRow {
    /// The number that stands for the key.
    pub id: OwnDeviceId,
    /// The name that the person gave the device, or `None`. It tells nobody
    /// which device this is: two devices can have the same one, so it never
    /// stands without the fingerprint.
    pub name: Option<LocalNameText>,
    /// The short fingerprint of the key.
    pub fingerprint: DeviceFingerprintText,
    /// What the key is.
    pub state: DeviceState,
    /// Whether the key is the key of this device. The library decides it by
    /// the key, never by the id.
    pub this_device: bool,
}

/// Why the removal of a device is not finished: what a mailbox of this device
/// still waits for after another device was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalWait {
    /// The own node did not take the new key of the inbox.
    Refused,
    /// This device could not read or save its own data.
    LocalFailure,
    /// The own node was not reached, or did not say that it took the new key.
    NoAnswer,
    /// The own node took the new key, and not every contact has it yet.
    ContactsNotTold,
}

/// What the account library says of the devices of the own account.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnDevices {
    /// One row for each device key, in the order of the library.
    pub rows: Vec<DeviceRow>,
    /// Why the removal of a device is not finished, one for each mailbox that
    /// waits. Empty when nothing waits.
    pub waits: Vec<RemovalWait>,
}

/// Prints how many rows there are and none of them: a row holds a name.
impl fmt::Debug for OwnDevices {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OwnDevices")
            .field("rows", &self.rows.len())
            .field("waits", &self.waits)
            .finish()
    }
}

/// Why the name of a device was not saved or not removed. The name is as it
/// was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceNameFault {
    /// The text is no name.
    Text(NameFault),
    /// The account library lists no such device.
    NotListed,
    /// The store could not write the name.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why the devices were not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicesFault {
    /// The store could not be read.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}
