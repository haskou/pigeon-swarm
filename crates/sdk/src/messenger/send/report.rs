// SPDX-License-Identifier: AGPL-3.0-only
//! What a send reports: the outcome for each device of the recipient.

use pigeon_crypto::device::DeviceId as CryptoDeviceId;

use super::copies::QueuedCopyRef;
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
    reason = "how one device was reached (Put, Intro, Queued, Unreachable, Failed): the five ways of the send, which a caller must each report"
)]
pub enum Delivery {
    /// Written to the mailbox the device granted, with `Put`.
    Put,
    /// Left in the intro queue of the device.
    Intro,
    /// Stored in the outbox, and not taken by a node yet. Either it is sealed and its `Put`
    /// failed on the wire, no intro node answered, or an earlier copy of the device is queued
    /// ahead of it; or it is pending until its keys arrive: the list or the bundle of the contact
    /// could not be fetched, so the text waits under local protection and is sealed later
    /// ([`DeliveryState::Pending`](crate::DeliveryState::Pending)). The outbox sends it again
    /// ([`Messenger::resend_queued`](crate::Messenger::resend_queued)), also after a restart, and
    /// [`SendReport::copies`] names it.
    Queued,
    /// No card node took the intro blob, and at least one refused it.
    Unreachable(DeviceUnreachable),
    /// The message for this device could not be sealed or stored (a cap of the outbox is
    /// reached, no grant or bundle can be used, the device is not an active holder). Nothing was
    /// queued; a later send may try again.
    Failed(SdkError),
}

impl Delivery {
    /// Whether a device has the message: a `Put` or an intro blob took it. A queued, unreachable
    /// or failed device has none.
    #[must_use]
    pub(super) const fn took(&self) -> bool {
        matches!(self, Self::Put | Self::Intro)
    }
}

/// What a send did, for each active device of the recipient, in device-id order, and
/// whether it went to a contact whose identity is marked changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendReport {
    devices: Vec<(DeviceId, Delivery)>,
    copies: Vec<QueuedCopyRef>,
    identity_changed: bool,
}

impl SendReport {
    /// The report of a send that handled `devices`, in device-id order, and
    /// queued `copies`; `identity_changed` is the warning of the send gate.
    pub(super) fn new(
        devices: Vec<(CryptoDeviceId, Delivery)>,
        copies: Vec<QueuedCopyRef>,
        identity_changed: bool,
    ) -> Self {
        Self {
            devices: devices
                .into_iter()
                .map(|(device, delivery)| (DeviceId::from_crypto(device), delivery))
                .collect(),
            copies,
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

    /// The copy the send queued for each device that has one, in device-id order: the copy that is
    /// live while it is queued, else the one a node took or that ended. A front end reads the
    /// state of a copy by it ([`Handle::outbox_state`](crate::Handle::outbox_state)). A device
    /// whose message could not be sealed has none.
    #[must_use]
    pub fn copies(&self) -> &[QueuedCopyRef] {
        &self.copies
    }

    /// Whether every device got the message.
    #[must_use]
    pub fn delivered_to_all(&self) -> bool {
        self.devices.iter().all(|(_, delivery)| delivery.took())
    }
}

/// What one [`Messenger::resend_queued`] did, in counts only: it names no
/// account, device, message or network.
///
/// [`Messenger::resend_queued`]: crate::Messenger::resend_queued
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResendReport {
    pub(super) sent: usize,
    pub(super) still_queued: usize,
    pub(super) failed: usize,
    pub(super) dropped: usize,
    pub(super) undecided: usize,
}

impl ResendReport {
    /// The copies a node took in this run, a copy sealed again included.
    #[must_use]
    pub const fn sent(&self) -> usize {
        self.sent
    }

    /// The copies of the devices this run tried that are still queued: a node
    /// did not answer, a grant is missing, or an earlier copy of the device is.
    #[must_use]
    pub const fn still_queued(&self) -> usize {
        self.still_queued
    }

    /// The copies that ended as `Failed` in this run: past their age limit at
    /// its start (every address of the account, before any node is asked),
    /// refused for good by the node they were bound to, or sent and never
    /// acknowledged (the re-sealed round, or a re-seal that found no queued
    /// room). A copy that crossed its age limit while the run was sending ends
    /// too and shows in `outbox_state`, but is not counted here.
    #[must_use]
    pub const fn failed(&self) -> usize {
        self.failed
    }

    /// The copies this run itself ended as `Dropped`: their device has no
    /// active holder in the list this run fetched, their account is no contact,
    /// or the text they carry is gone from the chat history. The copies of a
    /// key that the fetched list shows revoked are dropped inside the store of
    /// that list, before the run counts, and are not counted here
    /// ([`Messenger::outbox_state`] reads them).
    ///
    /// [`Messenger::outbox_state`]: crate::Messenger::outbox_state
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The copies awaiting their acknowledgement whose end this run could not
    /// decide because the store could not say whether the contact ever granted
    /// this device a write grant. They stay awaiting and the next run reads
    /// again.
    #[must_use]
    pub const fn undecided(&self) -> usize {
        self.undecided
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::device::DeviceId as CryptoDeviceId;

    use super::{Delivery, DeviceUnreachable, ResendReport, SendReport};
    use crate::{error::SdkError, identifiers::DeviceId};

    #[test]
    fn only_a_put_and_an_intro_blob_count_as_a_device_that_took_the_message() {
        let device = DeviceId::from_crypto(CryptoDeviceId::new(1).unwrap());
        assert!(Delivery::Put.took());
        assert!(Delivery::Intro.took());
        assert!(!Delivery::Unreachable(DeviceUnreachable { device }).took());
        assert!(!Delivery::Failed(SdkError::OwnDeviceRemoved).took());
        assert!(!Delivery::Queued.took());
    }

    #[test]
    fn a_send_is_delivered_to_all_only_when_every_device_took_it() {
        let device = |id| CryptoDeviceId::new(id).unwrap();
        let report = |deliveries: Vec<Delivery>| {
            let devices = (1..).map(device).zip(deliveries).collect();
            SendReport::new(devices, Vec::new(), false).delivered_to_all()
        };
        assert!(report(vec![Delivery::Put, Delivery::Intro]));
        assert!(!report(vec![
            Delivery::Put,
            Delivery::Failed(SdkError::OwnDeviceRemoved)
        ]));
        assert!(!report(vec![
            Delivery::Intro,
            Delivery::Unreachable(DeviceUnreachable {
                device: DeviceId::from_crypto(device(2)),
            })
        ]));
        assert!(report(Vec::new()), "no device asked, none failed");
    }

    #[test]
    fn the_report_carries_the_warning_of_the_gate() {
        assert!(SendReport::new(Vec::new(), Vec::new(), true).identity_changed());
        assert!(!SendReport::new(Vec::new(), Vec::new(), false).identity_changed());
    }

    #[test]
    fn a_fresh_report_counts_nothing() {
        let report = ResendReport::default();

        assert_eq!(
            (
                report.sent(),
                report.still_queued(),
                report.failed(),
                report.dropped()
            ),
            (0, 0, 0, 0)
        );
    }
}
