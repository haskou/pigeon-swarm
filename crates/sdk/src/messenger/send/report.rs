// SPDX-License-Identifier: AGPL-3.0-only
//! What a send reports: the outcome for each device of the recipient. What a resend reports: its
//! counts, and what the outbox still holds for the account after it ran.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_core::outbox::left::Left;
use pigeon_crypto::device::DeviceId as CryptoDeviceId;

#[cfg(doc)]
use super::copies::MessageId;
use super::copies::{HistoryRowId, QueuedCopyRef};
use crate::{error::SdkError, identifiers::DeviceId};

/// No intro node of the target took the message for this device, and each of them refused it for
/// good: its size, or the put. A full queue, a spent ticket limiter and a device the node does not
/// serve are not that on a send: the message waits in the outbox and is
/// [`Delivery::Queued`], because a node answers one way for them (ADR 0021 sections 2.6.2,
/// rule 9, and 2.7; ADR 0022 section 2.4, item 5). One exception: a grant-only message of the
/// rotation, which is never queued, is this as soon as one node refused it, for good or not. It
/// carries no cause.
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
    /// failed on the wire, no intro node answered, gave a ticket or had room, or an earlier copy
    /// of the device is queued ahead of it; or it is pending until its keys arrive: the list or
    /// the bundle of the contact could not be fetched, so the text waits under local protection
    /// and is sealed later ([`DeliveryState::Pending`](crate::DeliveryState::Pending)). The outbox
    /// sends it again ([`Messenger::resend_queued`](crate::Messenger::resend_queued)), also after a
    /// restart, and [`SendReport::copies`] names it.
    Queued,
    /// The copy ended without a node taking it: every intro node of the target refused it for
    /// good.
    Unreachable(DeviceUnreachable),
    /// The message for this device could not be sealed or stored (a cap of the outbox is
    /// reached, no grant or bundle can be used, the device is not an active holder), or the
    /// history row of the send was replaced by a delete of the conversation after an earlier
    /// copy committed it: this device and every one after it are marked so and none is routed.
    /// Nothing was queued for it then. A copy that was queued behind an earlier one and ended in
    /// this send, at its age limit or because its device is no longer active, is one too. Nothing
    /// is left to send in either case.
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

/// A text that was kept with no send ([`Handle::keep_text`](crate::handle::Handle::keep_text)): it
/// is in the chat history and waits for its keys. It exists only when the text is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct KeptText {
    row: HistoryRowId,
}

impl KeptText {
    /// The kept text of the history row `row`.
    pub(super) const fn of(row: HistoryRowId) -> Self {
        Self { row }
    }

    /// The id of the history row of the text: the one its unsent text had.
    #[must_use]
    pub const fn history_row(&self) -> HistoryRowId {
        self.row
    }
}

/// What a send did, for each active device of the recipient, in device-id order, and
/// whether it went to a contact whose identity is marked changed.
///
/// A send that returns a report committed at least one copy (ADR 0021 section 2.6.2, "What a
/// send reports"): a send that committed nothing is an error, and a report is never empty. A
/// device whose copy was not committed is [`Delivery::Failed`], and so is one whose committed copy
/// ended at its age limit or because the device is no longer active; a device that is
/// [`Delivery::Unreachable`] had its copy committed and the copy then ended without a node
/// taking it. [`SendReport::copies`] names the copies that were committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendReport {
    devices: Vec<(DeviceId, Delivery)>,
    copies: Vec<QueuedCopyRef>,
    row: Option<HistoryRowId>,
    identity_changed: bool,
    request_texts_deleted: usize,
}

impl SendReport {
    /// The report of a send that handled `devices`, in device-id order, and
    /// queued `copies`; `identity_changed` is the warning of the send gate.
    pub(super) fn new(
        devices: Vec<(CryptoDeviceId, Delivery)>,
        copies: Vec<QueuedCopyRef>,
        row: Option<HistoryRowId>,
        identity_changed: bool,
    ) -> Self {
        Self {
            devices: devices
                .into_iter()
                .map(|(device, delivery)| (DeviceId::from_crypto(device), delivery))
                .collect(),
            copies,
            row,
            identity_changed,
            request_texts_deleted: 0,
        }
    }

    /// This report, of a send that accepted a message request and deleted `count` of its texts.
    pub(super) const fn with_request_texts_deleted(mut self, count: usize) -> Self {
        self.request_texts_deleted = count;
        self
    }

    /// How many texts of the message request of this account were deleted when it was accepted,
    /// because the device that sent them is no longer in the device list of the account. They are
    /// not in the chat history and their sender is acknowledged nothing. Zero for most sends. A
    /// send that accepted the request and committed no copy tells the count in its error
    /// ([`SdkError::RequestAcceptedNotSent`]).
    #[must_use]
    pub const fn request_texts_deleted(&self) -> usize {
        self.request_texts_deleted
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

    /// The id of the history row the send stored its text in: the same id the own row carries in
    /// a history page, also after a reopen, and the one
    /// [`Handle::delivery_of_rows`](crate::Handle::delivery_of_rows) reads the delivery of the
    /// message by. `None` for a send that holds no text (a grant for the contact). It is local
    /// data and equals no [`MessageId`] of [`SendReport::copies`].
    #[must_use]
    pub const fn history_row(&self) -> Option<HistoryRowId> {
        self.row
    }

    /// Whether a node took the message for every device of the recipient: a `Put` or an intro
    /// blob stored its copy at a node. It does not say that a device has the message: a copy a
    /// node took awaits the acknowledgement of its device, and only
    /// [`DeliveryState::Acknowledged`](crate::DeliveryState::Acknowledged) says the device
    /// stored it. A report with no device is never true.
    #[must_use]
    pub fn taken_for_every_device(&self) -> bool {
        !self.devices.is_empty() && self.devices.iter().all(|(_, delivery)| delivery.took())
    }
}

/// What one [`Messenger::resend_queued`] did, in counts only: it names no
/// account, device, message or network.
///
/// The counts of the run (`sent`, `still_queued`, `failed`, `dropped`, `undecided`) say what
/// this call did and are zero for an address that waits; `waiting_for_inbox` counts the copies it
/// left alone until the inbox is read, under every address. What is left comes after them: the
/// copies and kept texts still to send, the copies awaiting their acknowledgement and the time of
/// the next attempt, read from the stored rows after the run ([`ResendReport::to_send`]). A
/// caller that retries stops when [`ResendReport::nothing_left`], never on a count of the run.
///
/// [`Messenger::resend_queued`]: crate::Messenger::resend_queued
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResendReport {
    pub(super) sent: usize,
    pub(super) still_queued: usize,
    pub(super) failed: usize,
    pub(super) dropped: usize,
    pub(super) undecided: usize,
    pub(super) waiting_for_inbox: usize,
    pub(super) left: Left,
}

impl ResendReport {
    /// The copies a node took in this run, a copy sealed again included.
    #[must_use]
    pub const fn sent(&self) -> usize {
        self.sent
    }

    /// The copies of the devices this run tried that are still queued: a node
    /// did not answer, gave no ticket or had no room, a grant is missing, or an earlier copy of
    /// the device is.
    #[must_use]
    pub const fn still_queued(&self) -> usize {
        self.still_queued
    }

    /// The copies that ended as `Failed` in this run: past their age limit at
    /// its start (every address of the account, before any node is asked; one
    /// sealed again only once the own mailboxes were read to empty),
    /// refused for good by every intro node of the target (a copy with no text
    /// that starts no session also when one had no ticket or no room for it while
    /// a grant is held), a copy with no text whose own grant is of no use (its node refused
    /// it, this device may not dial its address, or a `Put` there is withheld), or sent and never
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

    /// The copies a node took whose wait is over and that this run neither ended nor sealed again,
    /// and the copies sealed again that are still queued and that it neither sent nor ended,
    /// because their acknowledgement may still wait in the own mailbox of their network, or of any
    /// network for a message that had a copy by an intro node: it was not read to empty (new blobs,
    /// a full answer, a node that did not answer, or a mailbox of another network that was not
    /// read lately). They keep their state, and none is sent. Above zero, read the inbox of
    /// every network of the profile until it gives nothing, then resend again at once. If
    /// that resend still counts copies, or the inbox cannot be read, wait as after a failed send
    /// before the next try: [`ResendReport::next_attempt`] is not after now for such a copy, and a
    /// node can keep a mailbox from ever running empty.
    #[must_use]
    pub const fn waiting_for_inbox(&self) -> usize {
        self.waiting_for_inbox
    }

    /// The copies and kept texts of the account that no node took, counted from the stored rows
    /// after the run: a copy that waits for its address, a text kept until its keys arrive, a
    /// copy behind another of its device and a copy of a closed send gate are all counted. A
    /// resend that returns with this above zero has more to do; it is zero only when nothing is
    /// queued or kept.
    #[must_use]
    pub const fn to_send(&self) -> usize {
        self.left.to_send()
    }

    /// The copies a node took that no acknowledgement answered yet, counted from the stored rows
    /// after the run. They need no send, only an acknowledgement or, after the wait of ADR 0021
    /// section 2.6.2, "Re-seal", a seal again.
    #[must_use]
    pub const fn awaiting_ack(&self) -> usize {
        self.left.awaiting()
    }

    /// When a resend next has something to do, from the stored rows and the waits of this open of
    /// the profile: the earliest of the end of the wait of an address that holds a copy to send
    /// and the end of the wait before a copy awaiting its acknowledgement is sealed again. A time
    /// that is not after now means the waits are over, not that a resend moves the copy: a kept
    /// text or a copy held by a closed send gate, or bound to another network, is due at once and
    /// stays left until the identity is reconfirmed or a resend runs on that network. A copy that
    /// a new session state made due early and whose text is past its age limit is due at once too
    /// and stays left until its own wait has passed. `None` when nothing is left.
    ///
    /// The waits of the addresses live in memory for one open of the profile: after a reopen
    /// every address with a copy to send is due, and its time is the time of the report.
    #[must_use]
    pub fn next_attempt(&self) -> Option<SystemTime> {
        let milliseconds = self.left.next_attempt_ms()?;
        UNIX_EPOCH.checked_add(Duration::from_millis(milliseconds))
    }

    /// Whether the outbox holds nothing for the account: no copy or kept text to send and none
    /// awaiting its acknowledgement. The only state in which a caller that retries may stop and
    /// forget the account.
    #[must_use]
    pub const fn nothing_left(&self) -> bool {
        self.left.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use pigeon_core::outbox::left::{AddressToSend, AwaitingCopy, Left};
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
    fn a_node_took_the_message_for_every_device_only_when_every_device_has_a_taken_copy() {
        let device = |id| CryptoDeviceId::new(id).unwrap();
        let report = |deliveries: Vec<Delivery>| {
            let devices = (1..).map(device).zip(deliveries).collect();
            SendReport::new(devices, Vec::new(), None, false).taken_for_every_device()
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
        assert!(!report(Vec::new()), "no device, nothing taken");
        assert!(report(vec![Delivery::Put]), "a single device that took it");
    }

    #[test]
    fn the_report_carries_the_warning_of_the_gate() {
        assert!(SendReport::new(Vec::new(), Vec::new(), None, true).identity_changed());
        assert!(!SendReport::new(Vec::new(), Vec::new(), None, false).identity_changed());
    }

    #[test]
    fn a_fresh_report_counts_nothing_and_leaves_nothing() {
        let report = ResendReport::default();

        assert_eq!(
            (
                report.sent(),
                report.still_queued(),
                report.failed(),
                report.dropped(),
                report.undecided()
            ),
            (0, 0, 0, 0, 0)
        );
        assert_eq!((report.to_send(), report.awaiting_ack()), (0, 0));
        assert_eq!(report.next_attempt(), None);
        assert!(report.nothing_left());
    }

    /// The report forwards what the core rule gives, and turns its milliseconds into a time. The
    /// rule itself (the earliest of the times, the sums) is tested in `pigeon_core::outbox::left`.
    #[test]
    fn the_report_forwards_the_counts_and_the_time_of_the_left_value() {
        let left = Left::of(
            &[AddressToSend {
                copies: 2,
                due_ms: 9_000,
            }],
            &[AwaitingCopy {
                reseal_due_ms: 4_500,
                address_due_ms: 0,
            }],
        );
        let report = ResendReport {
            left,
            ..ResendReport::default()
        };

        assert_eq!((report.to_send(), report.awaiting_ack()), (2, 1));
        assert_eq!(
            report.next_attempt(),
            Some(UNIX_EPOCH + Duration::from_millis(4_500))
        );
        assert!(!report.nothing_left());
    }
}
