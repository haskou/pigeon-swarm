// SPDX-License-Identifier: AGPL-3.0-only
//! The devices of the own account, as the account library lists them.
//!
//! A row carries what the library knows of a device key and no more: its short
//! fingerprint, its state, and whether it is the key of this device. The
//! library gives a device no name, no date of linking and no time of last use,
//! so a row has none. The key itself never crosses the port: only the text of
//! its fingerprint, which is public and meant to be compared by eye.
//!
//! With the rows comes why the removal of a device is not finished
//! ([`RemovalWait`]): the cause and nothing else, so no time, no count and no
//! network reach the screen.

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

/// One device key of the own account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRow {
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnDevices {
    /// One row for each device key, in the order of the library.
    pub rows: Vec<DeviceRow>,
    /// Why the removal of a device is not finished, one for each mailbox that
    /// waits. Empty when nothing waits.
    pub waits: Vec<RemovalWait>,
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
