// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device accepts the reply of the new device: rules A1 to A8 of ADR 0025 section
//! 2.8.4. Step 4 (A9) is not here; it takes the [`AcceptedReply`] this module gives.
//!
//! Two calls, because two parties act:
//! - [`ExistingDevice::handle_reply_blob`] takes a blob read from the mailbox. A1 and A2 drop what
//!   is not for the linking handler or does not decrypt on the pending session; the wait goes on. A
//!   message that decrypts ends the wait (A4): a header claim other than a temporary identity's
//!   all-zero one ends the linking, and the reply is read strictly (A3): a refusal is A5, a
//!   confirmation is held.
//! - `ExistingDevice::accept_reply` (the public entry is [`ExistingDevice::apply_reply`]) needs the
//!   user's own confirmation of the account number (A6), then checks the key against the account's
//!   device list (A7) and the grants against its networks (A8).
//!
//! Every failure after the reply decrypted ends the linking and wipes the pending state with the
//! held reply in it.

use pigeon_core::{
    envelope::{Envelope, TEMPORARY_SENDER_CLAIM},
    linking::reply::{ConfirmedReply, ParsedReply, read_padded_reply},
};
use pigeon_crypto::{
    identity_records::{
        device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc,
        linking_bundle::verified::LINKING_DEVICE_ID,
    },
    write_grant::ReceivedWriteGrant,
};

use super::ExistingDevice;
use crate::identifiers::DeviceAuthPublicKey;
use crate::linking::{LinkingError, reply_error};
use crate::profile::devices::grants::gate::network_listed;

/// What one blob did to the pending linking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "what a poll of the linking reply did: dropped, held or cancelled, which a caller must each handle"
)]
pub enum ReplyEvent {
    /// The blob is not for the linking handler (A1), or does not decrypt on the
    /// pending session (A2), or is a second message (A4). Nothing changed and
    /// the wait goes on.
    Dropped,
    /// A reply of kind "confirmed" decrypted and parsed. It is held until the
    /// local user confirms the account number too (A6).
    Held,
    /// The new device refused (A5): the pending linking is wiped and the user
    /// is told.
    Cancelled,
}

/// A reply that passed A1 to A8 and is ready for step 4. It holds the new
/// device's private write keys: no `Clone`, `Debug` or `Display`.
pub struct AcceptedReply {
    device_key: DeviceAuthPublicKey,
    grants: Vec<ReceivedWriteGrant>,
}

impl AcceptedReply {
    /// The permanent device key `DeviceList` v+1 lists.
    #[must_use]
    pub const fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.device_key
    }

    /// The write grants of the new device's own mailboxes, ascending by
    /// network id, each for a network of the account.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn grants(&self) -> &[ReceivedWriteGrant] {
        &self.grants
    }

    /// Consumes the reply and returns the device key and the grants, which the
    /// caller then owns (and wipes on drop).
    #[must_use]
    pub(crate) fn into_parts(self) -> (DeviceAuthPublicKey, Vec<ReceivedWriteGrant>) {
        (self.device_key, self.grants)
    }
}

impl ExistingDevice {
    /// A1 to A5 on one blob of this device's mailbox.
    ///
    /// # Errors
    ///
    /// [`LinkingError::ReplyClaimNotTemporary`] when the reply decrypted on the
    /// pending session with a header claim other than the all-zero one, and
    /// [`LinkingError::ReplyUnreadable`] when it then broke the strict reader
    /// (A3): the linking is over and the pending state is wiped. Everything else that does not
    /// qualify is [`ReplyEvent::Dropped`], not an error, so a hostile blob
    /// cannot tell a probe from a hit.
    pub fn handle_reply_blob(&mut self, blob: &[u8]) -> Result<ReplyEvent, LinkingError> {
        self.end_pending_at_timeout();
        let Some(envelope) = self.envelope_naming_the_pending_identity(blob) else {
            return Ok(ReplyEvent::Dropped);
        };
        let Some(pending) = self.pending.as_mut() else {
            return Ok(ReplyEvent::Dropped);
        };
        let Ok(plaintext) = pending.session_mut().open_reply(&envelope.ciphertext) else {
            return Ok(ReplyEvent::Dropped);
        };
        // A temporary identity has no PQ key, so its one reply claims the
        // fixed all-zero value and no other: one reply has one header (ADR 0025
        // section 2.8.4). Checked after A2, so a blob that does not decrypt is
        // dropped whatever its claim. The claim is outside the ciphertext: the
        // mailbox node that holds the genuine reply can rewrite it and end the
        // linking, which costs availability only, as withholding the reply does.
        if envelope.sender_claim != TEMPORARY_SENDER_CLAIM {
            self.pending = None;
            return Err(LinkingError::ReplyClaimNotTemporary);
        }
        match read_padded_reply(&plaintext) {
            Ok(ParsedReply::Confirmed(reply)) => {
                pending.hold_reply(reply);
                Ok(ReplyEvent::Held)
            }
            Ok(ParsedReply::Refused) => {
                self.pending = None;
                Ok(ReplyEvent::Cancelled)
            }
            Err(error) => {
                self.pending = None;
                Err(LinkingError::ReplyUnreadable(reply_error(error)))
            }
        }
    }

    /// Whether `blob` is one the linking handler must take (A1): its clear
    /// envelope header names the pending temporary identity key and device 1,
    /// whatever its claim, which the handler then checks.
    /// `false` when no linking is pending, so nothing else reaches the handler
    /// and the pending state is the only way in. A blob for which this is
    /// `true` is the linking handler's even when it then fails A2: it must not
    /// fall through to the normal inbox, which could otherwise start a session
    /// with the temporary identity.
    pub(super) fn names_the_pending_identity(&mut self, blob: &[u8]) -> bool {
        self.end_pending_at_timeout();
        self.envelope_naming_the_pending_identity(blob).is_some()
    }

    fn envelope_naming_the_pending_identity(&self, blob: &[u8]) -> Option<Envelope> {
        let pending = self.pending.as_ref()?;
        let envelope = Envelope::decode(blob).ok()?;
        let names_the_pending_identity = &envelope.sender_identity
            == pending.temporary_identity_key()
            && envelope.sender_device.get() == LINKING_DEVICE_ID;
        names_the_pending_identity.then_some(envelope)
    }

    /// A6 to A8: the held reply, once the local user confirmed the safety
    /// number, checked against `device_list` and `identity_doc`.
    ///
    /// Crate-private on purpose: `device_list` must be
    /// the list fetched now, and the one caller that gives it is
    /// [`ExistingDevice::apply_reply`]; a public entry would let a caller pass a
    /// cached list.
    ///
    /// A7 checks the key against this local list, the account's current
    /// verified `DeviceList` as this device holds it, not against the node's
    /// `DeviceListJoin` (which the new device has not written yet).
    ///
    /// Returns `None` while there is no pending linking, no held reply, or no
    /// local confirmation. The pending state stays so the caller can finish
    /// step 4 and then end it with [`ExistingDevice::cancel_pending`].
    ///
    /// # Errors
    ///
    /// [`LinkingError::ReplyKeyIsTemporary`] and [`LinkingError::ReplyKeyKnown`]
    /// (A7), [`LinkingError::ReplyGrantForUnknownNetwork`] (A8). Each ends the
    /// linking and wipes the pending state.
    pub(crate) fn accept_reply(
        &mut self,
        device_list: &VerifiedDeviceList,
        identity_doc: &VerifiedIdentityDoc,
    ) -> Result<Option<AcceptedReply>, LinkingError> {
        self.end_pending_at_timeout();
        let Some(pending) = self.pending.as_mut() else {
            return Ok(None);
        };
        if !pending.account_number_confirmed() {
            return Ok(None);
        }
        let temporary_key = *pending.temporary_device_key();
        let Some(reply) = pending.take_reply() else {
            return Ok(None);
        };
        match check_reply(reply, &temporary_key, device_list, identity_doc) {
            Ok(accepted) => Ok(Some(accepted)),
            Err(error) => {
                self.pending = None;
                Err(error)
            }
        }
    }
}

/// A7 and A8.
fn check_reply(
    reply: ConfirmedReply,
    temporary_key: &DeviceAuthPublicKey,
    device_list: &VerifiedDeviceList,
    identity_doc: &VerifiedIdentityDoc,
) -> Result<AcceptedReply, LinkingError> {
    let (device_key, grants) = reply.into_parts();
    let device_key = DeviceAuthPublicKey::from_crypto(device_key);
    if &device_key == temporary_key {
        return Err(LinkingError::ReplyKeyIsTemporary);
    }
    if device_list
        .devices()
        .status(device_key.as_crypto())
        .is_some()
    {
        return Err(LinkingError::ReplyKeyKnown);
    }
    let networks = identity_doc.network_ids();
    if grants
        .iter()
        .any(|grant| !network_listed(networks, grant.network_id()))
    {
        return Err(LinkingError::ReplyGrantForUnknownNetwork);
    }
    Ok(AcceptedReply { device_key, grants })
}

#[cfg(test)]
mod tests;
