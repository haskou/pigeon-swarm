// SPDX-License-Identifier: AGPL-3.0-only
//! What a send reports: the outcome for each device of the recipient.

use pigeon_crypto::device::DeviceId as CryptoDeviceId;

use crate::{error::SdkError, identifiers::DeviceId};

/// No card node of the card took the message for this device: its intro queue
/// could not be written at any of them. It carries no cause: a node answers one
/// way for a full queue, a device it does not serve and a spent ticket limiter
/// (ADR 0021 section 2.7; ADR 0022 section 2.4, item 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no card node took the message for the device")]
#[expect(
    clippy::exhaustive_structs,
    reason = "one field that names the device; a report compares it by value"
)]
pub struct DeviceUnreachable {
    /// The device that could not be reached.
    pub device: DeviceId,
}

/// What happened to the message for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "how one device was reached (Put, Intro, Unreachable, Failed): the four ways of the send, which a caller must each report"
)]
pub enum Delivery {
    /// Written to the mailbox the device granted, with `Put`.
    Put,
    /// Left in the intro queue of the device.
    Intro,
    /// No card node took the intro blob, and at least one refused it.
    Unreachable(DeviceUnreachable),
    /// The message for this device could not be sealed, its `Put` failed on
    /// the wire, or no intro node answered. Nothing was recorded as sent; a
    /// later send may try again.
    Failed(SdkError),
}

/// What a send did, for each active device of the recipient, in device-id order,
/// and whether it went to a contact whose identity is marked changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendReport {
    devices: Vec<(DeviceId, Delivery)>,
    identity_changed: bool,
}

impl SendReport {
    /// The report of a send that handled `devices`, in device-id order;
    /// `identity_changed` is the warning of the send gate.
    pub(super) fn new(devices: Vec<(CryptoDeviceId, Delivery)>, identity_changed: bool) -> Self {
        Self {
            devices: devices
                .into_iter()
                .map(|(device, delivery)| (DeviceId::from_crypto(device), delivery))
                .collect(),
            identity_changed,
        }
    }

    /// The warning of spec section 3.2, "Verification": the recipient's
    /// identity is marked changed (a record signed by its identity key carries
    /// another post-quantum key) and the user never verified it, so the send
    /// went ahead. A verified contact so marked gets no send at all
    /// ([`SdkError::VerifiedIdentityChanged`]). The warning names no key.
    #[must_use]
    pub const fn identity_changed(&self) -> bool {
        self.identity_changed
    }

    /// The outcome per device.
    #[must_use]
    pub fn devices(&self) -> &[(DeviceId, Delivery)] {
        &self.devices
    }

    /// Whether every device got the message.
    #[must_use]
    pub fn delivered_to_all(&self) -> bool {
        self.devices
            .iter()
            .all(|(_, delivery)| matches!(delivery, Delivery::Put | Delivery::Intro))
    }
}

#[cfg(test)]
mod tests {
    use super::SendReport;

    #[test]
    fn the_report_carries_the_warning_of_the_gate() {
        assert!(SendReport::new(Vec::new(), true).identity_changed());
        assert!(!SendReport::new(Vec::new(), false).identity_changed());
    }
}
