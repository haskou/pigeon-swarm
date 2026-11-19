// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants that arrive with a device-bound message (ADR 0021 section
//! 2.5; card PS-502, holder SL-HOLD-PS502 H1).
//!
//! The core inbox decrypts, binds, unpads and reads the payload envelope on
//! that one slice (a grant body that is not exactly one record refuses the
//! whole message there). It hands the text out as the plaintext and holds a
//! grant apart with the provenance of the record the message was opened on.
//! This module takes the grant, decides whether it may be stored, and strips
//! it: what leaves the profile inbox is [`Received`], the text (with its sender
//! only when this open confirmed it) or a control message, never a grant. A
//! grant is judged by the gate below whatever the standing of the message: it
//! is stored under the sender's device address, and a send to that address runs
//! the first-send fetch of the open before it uses the grant.
//!
//! **The receive gate, in order**, after the session record was committed:
//!
//! 1. the record the message was opened on is `0x02` send-ready. A grant in a
//!    message opened on a `0x01` record is never stored here: it is held in
//!    memory for that receive only and kept after a receive-side R3, by an
//!    accepted correspondent's device only (see "A grant on a `0x01` record"
//!    below; spec section 4.5.5);
//! 2. the sender's device is the active holder of its id in the `DeviceList`
//!    the profile **held** before this message, never the one the message
//!    attached;
//! 3. the grant's network is listed by the sender's verified `IdentityDoc`;
//! 4. this device has a mailbox in that network;
//! 5. the sender is a peer, not this account: own devices carry grants by the
//!    linking provisioning, never by a message;
//! 6. the store's rules (`pigeon_store::received_grants`: one grant per sender
//!    device and network, the mailbox id fixed, a lower version ignored).
//!
//! A grant that fails a step, or that the store refuses or cannot write, is
//! dropped and nothing is written: the text was already committed with the
//! session, and the next message or the intro path carries the grant again. No
//! step logs anything. The set of accepted correspondents is not touched here:
//! a received message never makes its sender one.
//!
//! **A grant on a `0x01` record** (spec section 4.5.5, ADR 0021 section 2.5;
//! card PS-1307, holder SL-HOLD-PS1307). A correspondent's newly linked device
//! has no send-ready session with anyone, so every message of its fan-out opens
//! on a `0x01` record. The grant is kept only by an accepted correspondent's
//! device and only after the receive-side R3
//! (`device_send/grant_confirm.rs`), which needs a node and so is not made
//! here: this module runs the cheap local checks, in this order, and a grant that
//! passes them leaves as a [`HeldGrant`]. A message from a stranger therefore
//! causes no fetch.
//!
//! 1. the sender is another account than this one;
//! 2. the sender's account is an accepted correspondent (a malformed record is
//!    never read as one);
//! 3. the grant's network is listed by the sender's verified `IdentityDoc`;
//! 4. this device has a mailbox in that network.
//!
//! The first failure drops the grant, with no fetch and no log.

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_core::{account::Account, inbox::OpenOutcome};
use pigeon_crypto::{
    clock::Clock, identity_records::device_list::RemoteDevice,
    session::provenance::SessionProvenance, write_grant::ReceivedWriteGrant,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    correspondents, own_mailboxes,
    received_grants::{self, SenderDeviceAddress},
};
use zeroize::Zeroizing;

use super::{Profile, device_send::ConfirmedSender};
use crate::{contacts::StoredContact, linking::GrantSender};

/// What one blob of the own mailbox came to once the normal handler opened it:
/// the text of a message, with its sender only when this open confirmed it, or
/// a control message, which no history, user interface, event or binding shows.
/// A write grant never leaves in it.
pub(crate) enum Received {
    /// A message whose sender a `DeviceList` served in this open confirmed
    /// (`device_send/first_send.rs`, the receive side): its text, wiped on
    /// drop, and the confirmed device.
    Message(Zeroizing<Vec<u8>>, ConfirmedSender),
    /// A message whose sender no list served in this open confirmed: its text,
    /// wiped on drop, and no sender. It is shown with no sender name (ADR 0002
    /// section 2.10, R7 receive side).
    Unconfirmed(Zeroizing<Vec<u8>>),
    /// A control message (grant-only): nothing to show.
    Control,
}

/// No content in a test failure message: the text is message content.
#[cfg(test)]
impl std::fmt::Debug for Received {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Message(..) => "Message(..)",
            Self::Unconfirmed(_) => "Unconfirmed(..)",
            Self::Control => "Control",
        })
    }
}

#[cfg(test)]
impl Received {
    /// The text of a message, confirmed or not, for the tests that expect one.
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Message(text, _) | Self::Unconfirmed(text) => text,
            Self::Control => panic!("a message was expected, a control message arrived"),
        }
    }

    /// The device that confirmed the sender, `None` for an unconfirmed message
    /// or a control message.
    pub(crate) fn confirmed_sender(&self) -> Option<&RemoteDevice> {
        match self {
            Self::Message(_, sender) => Some(sender.as_ref()),
            Self::Unconfirmed(_) | Self::Control => None,
        }
    }
}

/// A grant that arrived on a `0x01` record and passed the cheap local checks of
/// the module documentation: held in memory for one receive, until the
/// receive-side R3 (`device_send/grant_confirm.rs`) keeps or drops it.
///
/// Only the receive gate makes one (the fields are private to this module). No
/// `Debug`, `Display`, `Clone` or `Serialize`: it holds a write key, which wipes
/// itself on drop through the type of its field (`ReceivedWriteGrant`).
pub(crate) struct HeldGrant {
    grant: ReceivedWriteGrant,
    /// The device the message was opened on.
    sender: RemoteDevice,
}

impl HeldGrant {
    /// The grant and the device that sent it, for the confirmation.
    pub(crate) fn into_parts(self) -> (ReceivedWriteGrant, RemoteDevice) {
        (self.grant, self.sender)
    }
}

/// The class N directory connection of a receiver, behind an object-safe seam so
/// that the receiver keeps its type parameters: the one thing a [`HeldGrant`] is
/// given to (`device_send/grant_confirm.rs`).
pub(crate) trait HeldGrantConfirmer: crate::own_recheck::OwnListLearner {
    /// Keeps or drops `held` on this connection after the receive-side R3.
    /// Nothing is returned and nothing fails: a grant that is not kept is gone.
    fn confirm<'call>(
        &'call mut self,
        profile: &'call Profile,
        parts: (&'call Account, &'call Arc<dyn Clock>),
        held: HeldGrant,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>>;
}

/// Where a device-bound message came from, as the receive path knows it.
pub(super) struct GrantSource<'a> {
    /// The active holder of the claimed device id in the `DeviceList` the
    /// profile held before this message; `None` for a sender it did not hold.
    pub(super) held_holder: Option<&'a RemoteDevice>,
    /// The device the message was opened on.
    pub(super) sender: &'a RemoteDevice,
    /// The networks the sender's verified `IdentityDoc` lists.
    pub(super) sender_networks: &'a [NetworkId],
}

impl<'a> GrantSource<'a> {
    /// The source of a message from `sender`, whose verified `IdentityDoc` is
    /// the one of `contact`; `held_holder` as the field says.
    pub(super) fn of(
        held_holder: Option<&'a RemoteDevice>,
        sender: &'a RemoteDevice,
        contact: &'a StoredContact,
    ) -> Self {
        Self {
            held_holder,
            sender,
            sender_networks: contact.identity_doc().network_ids(),
        }
    }
}

impl Profile {
    /// [`Profile::received_holding`] for a message whose sender cannot hold a
    /// grant on a `0x01` record (the own account's sibling: step 1 of its
    /// checks), so nothing is held.
    pub(super) fn received(
        &self,
        opened: OpenOutcome,
        source: &GrantSource<'_>,
        standing: Option<ConfirmedSender>,
    ) -> Received {
        self.received_holding(opened, source, standing).0
    }

    /// Takes the grant out of `opened`, stores it when the receive gate lets it
    /// (module documentation), holds it when it came on a `0x01` record from an
    /// accepted correspondent, and returns what is left to hand out: a message
    /// names its sender only with `standing`, the confirmation of this open
    /// (`ListsFetched::confirm`).
    pub(super) fn received_holding(
        &self,
        mut opened: OpenOutcome,
        source: &GrantSource<'_>,
        standing: Option<ConfirmedSender>,
    ) -> (Received, Option<HeldGrant>) {
        let held = opened
            .take_write_grant()
            .and_then(|grant| match opened.provenance() {
                SessionProvenance::SendReady => {
                    self.keep_received_grant(SessionProvenance::SendReady, source, &grant);
                    None
                }
                SessionProvenance::BoundNotConfirmed => self.hold_bound_record_grant(source, grant),
            });
        let received = match (opened.is_control(), standing) {
            (true, _) => Received::Control,
            (false, Some(sender)) => Received::Message(opened.plaintext, sender),
            (false, None) => Received::Unconfirmed(opened.plaintext),
        };
        (received, held)
    }

    /// The cheap local checks for a grant on a `0x01` record (module
    /// documentation), in order; the grant is held when every one passes.
    pub(super) fn hold_bound_record_grant(
        &self,
        source: &GrantSource<'_>,
        grant: ReceivedWriteGrant,
    ) -> Option<HeldGrant> {
        let network = grant.network_id();
        let account = source.sender.account_id();
        let passes = account != &self.account_id
            && matches!(correspondents::contains(&self.database, account), Ok(true))
            && source.sender_networks.contains(network)
            && own_mailboxes::networks(&self.database).is_ok_and(|own| own.contains(network));
        passes.then(|| HeldGrant {
            grant,
            sender: *source.sender,
        })
    }

    /// Stores `grant` when every step of the receive gate passes; drops it
    /// otherwise.
    pub(super) fn keep_received_grant(
        &self,
        provenance: SessionProvenance,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) {
        if !self.admits(provenance, source, grant) {
            return;
        }
        let sender = GrantSender::of_device(source.sender.account_id(), source.sender.key());
        let Ok(sender) = SenderDeviceAddress::parse(&sender.to_address()) else {
            return;
        };
        // Refused or not written: dropped (module documentation).
        let _ = received_grants::store(&self.database, &self.root_key, &sender, grant);
    }

    /// Steps 1 to 5 of the receive gate, in that order.
    fn admits(
        &self,
        provenance: SessionProvenance,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) -> bool {
        let network = grant.network_id();
        provenance == SessionProvenance::SendReady
            && source.held_holder == Some(source.sender)
            && source.sender_networks.contains(network)
            && own_mailboxes::networks(&self.database).is_ok_and(|own| own.contains(network))
            && source.sender.account_id() != &self.account_id
    }
}
