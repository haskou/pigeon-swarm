// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants that arrive with a device-bound message (ADR 0021 section
//! 2.5; card PS-502, holder SL-HOLD-PS502 H1).
//!
//! The core inbox decrypts, binds, unpads and reads the payload envelope on
//! that one slice (a grant body that is not exactly one record refuses the
//! whole message there). It hands the text out as the plaintext and holds a
//! grant apart with the provenance of the record the message was opened on.
//! This module takes the grant, decides whether it may be stored, and strips
//! it: what leaves the profile inbox is [`Received`], the text or a control
//! message, never a grant.
//!
//! **The receive gate, in order**, after the session record was committed:
//!
//! 1. the record the message was opened on is `0x02` send-ready: a grant in a
//!    first message bound to a `0x01` record is dropped, never stored nor held
//!    for later (decision R2 of the holder note);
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

use pigeon_core::inbox::OpenOutcome;
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, session::provenance::SessionProvenance,
    write_grant::ReceivedWriteGrant,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    own_mailboxes,
    received_grants::{self, SenderDeviceAddress},
};
use zeroize::Zeroizing;

use super::Profile;
use crate::{contacts::StoredContact, linking::GrantSender};

/// What one blob of the own mailbox came to once the normal handler opened it:
/// the text of a message, or a control message, which no history, user
/// interface, event or binding shows. A write grant never leaves in it.
pub(crate) enum Received {
    /// A message: its text, wiped on drop.
    Message(Zeroizing<Vec<u8>>),
    /// A control message (grant-only): nothing to show.
    Control,
}

/// No content in a test failure message: the text is message content.
#[cfg(test)]
impl std::fmt::Debug for Received {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Message(_) => "Message(..)",
            Self::Control => "Control",
        })
    }
}

#[cfg(test)]
impl Received {
    /// The text of a message, for the tests that expect one.
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Message(text) => text,
            Self::Control => panic!("a message was expected, a control message arrived"),
        }
    }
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
    /// Takes the grant out of `opened`, stores it when the receive gate lets
    /// it (module documentation) and returns what is left to hand out.
    pub(super) fn received(&self, mut opened: OpenOutcome, source: &GrantSource<'_>) -> Received {
        if let Some(grant) = opened.take_write_grant() {
            self.keep_received_grant(opened.provenance(), source, &grant);
        }
        if opened.is_control() {
            Received::Control
        } else {
            Received::Message(opened.plaintext)
        }
    }

    /// Stores `grant` when every step of the receive gate passes; drops it
    /// otherwise.
    pub(super) fn keep_received_grant(
        &self,
        provenance: Option<SessionProvenance>,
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
        provenance: Option<SessionProvenance>,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) -> bool {
        let network = grant.network_id();
        provenance == Some(SessionProvenance::SendReady)
            && source.held_holder == Some(source.sender)
            && source.sender_networks.contains(network)
            && own_mailboxes::networks(&self.database).is_ok_and(|own| own.contains(network))
            && source.sender.account_id() != &self.account_id
    }
}
