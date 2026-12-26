// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: a small file of three secret-holding types.
//!
//! The grants the gate holds in memory for one receive, until the receiver
//! keeps or drops them (a correspondent's on a `0x01` record, G2; a sibling's,
//! G5), and the answer token of an accepted correspondent's intro message
//! (W10). Their fields are visible to the gate alone, so only the gate makes
//! one.

use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};

/// A grant on a `0x01` record that passed G2, held until R3 keeps or drops it
/// (G3, G4). No `Debug`, `Display`, `Clone` or `Serialize`: it holds a write
/// key, wiped on drop through its field (`ReceivedWriteGrant`).
pub(crate) struct HeldGrant {
    pub(super) grant: ReceivedWriteGrant,
    pub(super) sender: RemoteDevice,
}

impl HeldGrant {
    /// The sender, for the confirmation; only [`Profile::keep_grant`] takes the
    /// grant out.
    pub(crate) const fn sender(&self) -> &RemoteDevice {
        &self.sender
    }

    /// Whether both came from one device for one network, so only one of them can be kept.
    pub(crate) fn is_beside(&self, other: &Self) -> bool {
        self.sender == other.sender && self.grant.network_id() == other.grant.network_id()
    }

    /// Whether this one is of a later registration of the mailbox than `other`.
    pub(crate) fn is_newer_than(&self, other: &Self) -> bool {
        self.grant.registration_version() > other.grant.registration_version()
    }
}

/// A grant a sibling sent that passed G5, held for one receive
/// (`Profile::hold_own_grant`). Same secrecy rules as [`HeldGrant`].
pub(crate) struct HeldOwnGrant {
    pub(super) grant: ReceivedWriteGrant,
    pub(super) sender: RemoteDevice,
}

/// What an open of the own mailbox held for the receiver, taken out once.
pub(crate) enum Held {
    /// G2: from an accepted correspondent, kept after R3 (G3).
    Correspondent(HeldGrant),
    /// G5: from a sibling device, kept by `Profile::keep_own_grant` (G6).
    Own(HeldOwnGrant),
}

/// The answer an open of an accepted correspondent's intro-queue message hands
/// the receiver (spec section 4.5.5, way 2): the device the decrypt-then-bind
/// bound, for the one grant-only send that answers it; taken out once.
pub(crate) struct IntroAnswer {
    pub(super) sender: RemoteDevice,
}

impl IntroAnswer {
    /// The device the message was opened on.
    pub(crate) const fn sender(&self) -> &RemoteDevice {
        &self.sender
    }
}
