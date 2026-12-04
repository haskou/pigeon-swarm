// SPDX-License-Identifier: AGPL-3.0-only
//! Sealing the one reply of the new device on the temporary session (ADR 0025
//! sections 2.8.1 and 2.8.4).
//!
//! The two kinds of reply have two methods, and neither takes the other's
//! inputs: the reply of kind "confirmed" hands over a device key and write
//! grants, so it needs the [`FreshDeviceList`] token of the R3 fetch; the reply
//! of kind "refused" hands over nothing and takes no list. The payload is built
//! inside each method from its own inputs, never passed in, so a confirmed
//! payload cannot be sealed through the method that skips R3.

use pigeon_crypto::{
    identity_records::device_list::VerifiedDeviceList, secret_payload::SecretPayload,
    session::linking::error::ProvisioningError, write_grant::WriteGrant,
};

use super::AcceptedProvisioning;
use crate::error::ProvisioningCause;
use crate::identifiers::DeviceAuthPublicKey;
use crate::linking::{
    LinkingError, ReplyBody, ReplyError, new_device_side::new_device::FreshDeviceList, write_reply,
};

/// Why the one reply of the linking could not be sealed. No variant carries a
/// key, a grant or a payload byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SealReplyError {
    /// The reply does not fit the format (too many grants, a field too long).
    #[error(transparent)]
    NotWritable(ReplyError),
    /// The temporary session refused: it was used or ended, or the initiator is
    /// not the active holder of its id in the list.
    #[error(transparent)]
    Session(#[from] ProvisioningError),
}

impl From<SealReplyError> for LinkingError {
    fn from(error: SealReplyError) -> Self {
        match error {
            SealReplyError::NotWritable(error) => Self::ReplyNotWritable(error),
            SealReplyError::Session(error) => Self::Provisioning(ProvisioningCause(error)),
        }
    }
}

impl AcceptedProvisioning {
    /// Seals the reply of kind "confirmed" (kind `0x01`: the device key and the
    /// grants) as the one reply of the linking (ADR 0025 sections 2.8.1 and
    /// 2.8.4). The initiator must be the active holder of its device id in
    /// `fresh`.
    ///
    /// This is R3: `fresh` is the account's `DeviceList` as the new device just
    /// fetched and verified it. The token is the only list the method accepts
    /// and only [`NewDeviceLinking::send_reply`](crate::linking::NewDeviceLinking::send_reply)'s
    /// fetch makes one, so a confirmed reply cannot be sealed on the list the
    /// provisioning carried or on a cached one.
    /// The reply is built here from the key and the grants, so the payload cannot
    /// be a refusal sealed without R3, and the refused payload cannot be
    /// replaced by a confirmed one: see [`AcceptedProvisioning::seal_refused_reply`].
    ///
    /// # Errors
    ///
    /// [`SealReplyError::Session`] with [`ProvisioningError::AlreadySealed`]
    /// when the session was already used or ended, and with the errors of
    /// `BoundProvisioning::seal_reply` otherwise (R3 failed:
    /// [`ProvisioningError::InitiatorNotActive`]);
    /// [`SealReplyError::NotWritable`] when the reply does not fit.
    pub(crate) fn seal_confirmed_reply(
        &mut self,
        fresh: &FreshDeviceList,
        device_key: &DeviceAuthPublicKey,
        grants: &[WriteGrant],
    ) -> Result<Vec<u8>, SealReplyError> {
        let payload = write_reply(&ReplyBody::Confirmed { device_key, grants })
            .map_err(SealReplyError::NotWritable)?;
        self.seal(fresh.list_crypto(), &payload)
    }

    /// Seals the reply of kind "refused" (kind `0x02`: two bytes, no key and no
    /// grant) as the one reply of the linking.
    ///
    /// It runs no R3 and takes no list: the reply hands nothing over, and a
    /// fetch would make the refusal depend on the network. The session accepts
    /// the seal against the `DeviceList` the provisioning itself carried, in
    /// which the existing device is active. The body is fixed here, so this
    /// method cannot seal a confirmed reply.
    ///
    /// # Errors
    ///
    /// [`SealReplyError::Session`] when the session was already used or ended
    /// or the carried list does not show the initiator active;
    /// [`SealReplyError::NotWritable`] when the reply does not fit.
    pub(crate) fn seal_refused_reply(&mut self) -> Result<Vec<u8>, SealReplyError> {
        let payload = write_reply(&ReplyBody::Refused).map_err(SealReplyError::NotWritable)?;
        let Self {
            bound, device_list, ..
        } = self;
        bound
            .as_mut()
            .ok_or(ProvisioningError::AlreadySealed)?
            .seal_reply(device_list, &payload)
            .map_err(SealReplyError::Session)
    }

    fn seal(
        &mut self,
        initiator_devices: &VerifiedDeviceList,
        reply: &SecretPayload,
    ) -> Result<Vec<u8>, SealReplyError> {
        self.bound
            .as_mut()
            .ok_or(ProvisioningError::AlreadySealed)?
            .seal_reply(initiator_devices, reply)
            .map_err(SealReplyError::Session)
    }
}
