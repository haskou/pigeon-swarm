// SPDX-License-Identifier: AGPL-3.0-only
//! The grants the gate holds in memory for one receive, until the receiver
//! keeps or drops them: a correspondent's grant on a `0x01` record (G2) and a
//! sibling's (G5); and the token of the answer to an accepted correspondent's
//! intro message (W10). Their fields are visible to the gate alone, so only the
//! gate makes one.

use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};

/// A grant that arrived on a `0x01` record and passed G2: held in memory for one
/// receive, until the receive-side R3 (`device_send/grant_confirm.rs`) keeps or
/// drops it (G3, G4).
///
/// Only the gate makes one (the fields are visible to the gate alone). No
/// `Debug`, `Display`, `Clone` or `Serialize`: it holds a write key, which wipes
/// itself on drop through the type of its field (`ReceivedWriteGrant`).
pub(crate) struct HeldGrant {
    pub(super) grant: ReceivedWriteGrant,
    /// The device the message was opened on.
    pub(super) sender: RemoteDevice,
}

impl HeldGrant {
    /// The device that sent the grant, for the confirmation. The grant itself
    /// stays inside: only [`Profile::keep_grant`] takes it out.
    pub(crate) const fn sender(&self) -> &RemoteDevice {
        &self.sender
    }
}

/// A grant a sibling device sent that passed G5, held in memory for one receive.
///
/// Only the gate makes one, in `Profile::hold_own_grant` (the fields are
/// visible to the gate alone). No `Debug`, `Display`, `Clone` or `Serialize`: it
/// holds a write key, which wipes itself on drop through the type of its field
/// (`ReceivedWriteGrant`).
pub(crate) struct HeldOwnGrant {
    pub(super) grant: ReceivedWriteGrant,
    /// The sibling device the message was opened on.
    pub(super) sender: RemoteDevice,
}

/// What an open of the own mailbox held for the receiver, taken out once: the
/// slot of the receive path holds one of two kinds of grant, and each kind has
/// its own rows.
pub(crate) enum Held {
    /// G2: a grant on a `0x01` record from an accepted correspondent, kept after
    /// the receive-side R3 (G3).
    Correspondent(HeldGrant),
    /// G5: a grant from a sibling device, kept by `Profile::keep_own_grant`
    /// (G6).
    Own(HeldOwnGrant),
}

/// The answer an open of an accepted correspondent's message from the intro
/// queue hands the receiver (spec section 4.5.5, way 2, third bullet): the
/// device the decrypt-then-bind of that open bound, for the one grant-only send
/// that answers it.
///
/// Only the gate makes one, in `IntroAnswer::minted` (`gate/answer.rs`): the
/// field is visible to the gate alone, and the answer takes the device out once
/// with [`IntroAnswer::into_sender`] (`Profile::answer_intro`,
/// `sessions/intro_answer.rs`). No `Debug`, `Display`, `Clone` or `Serialize`.
pub(crate) struct IntroAnswer {
    pub(super) sender: RemoteDevice,
}

impl IntroAnswer {
    /// The device the message was opened on, taking the token: the answer to it
    /// is made once.
    pub(in crate::profile) const fn into_sender(self) -> RemoteDevice {
        self.sender
    }
}
