// SPDX-License-Identifier: AGPL-3.0-only
//! The devices of the own account, as the account library lists them.
//!
//! A row carries what the library knows of a device key and no more: its short
//! fingerprint, its state, and whether it is the key of this device. The
//! library gives a device no name, no date of linking and no time of last use,
//! so a row has none. The key itself never crosses the port: only the text of
//! its fingerprint, which is public and meant to be compared by eye.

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
