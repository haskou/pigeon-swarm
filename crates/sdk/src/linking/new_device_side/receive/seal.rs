// SPDX-License-Identifier: AGPL-3.0-only
//! Deciding R3 for, and sealing, the one reply of the new device on the
//! temporary session (ADR 0025 sections 2.8.1, 2.8.4 and 9.7).
//!
//! The two kinds of reply have separate methods and neither takes the other's
//! inputs: the reply of kind "confirmed" hands over a device key and write
//! grants, so it is sealed only with the `SendReadyConfirmation` that
//! `decide_reply` returned from every answer of the node rotation; the reply of
//! kind "refused" hands over nothing, takes no list and no confirmation, and
//! `pigeon-crypto` seals only its fixed padded body. The payload is built
//! inside each method from its own inputs, never passed in.

use pigeon_crypto::{
    error::RecordError,
    identity_records::fetched::FetchedAnswers,
    session::{
        linking::error::ProvisioningError,
        send_ready::{R3Outcome, SendReadyConfirmation},
    },
    write_grant::WriteGrant,
};

use super::AcceptedProvisioning;
use crate::error::ProvisioningCause;
use crate::identifiers::DeviceAuthPublicKey;
use crate::linking::{LinkingError, ReplyBody, ReplyError, write_reply};

/// Why the one reply of the linking could not be sealed. No variant carries a
/// key, a grant or a payload byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SealReplyError {
    /// The reply does not fit the format (too many grants, a field too long).
    #[error(transparent)]
    NotWritable(ReplyError),
    /// The temporary session refused: it was used or ended, or the
    /// confirmation is not the initiator's.
    #[error(transparent)]
    Session(#[from] ProvisioningError),
    /// The answers could not be decided on (see `BoundProvisioning::decide_reply`).
    #[error(transparent)]
    Decision(#[from] RecordError),
}

impl From<SealReplyError> for LinkingError {
    fn from(error: SealReplyError) -> Self {
        match error {
            SealReplyError::NotWritable(error) => Self::ReplyNotWritable(error),
            SealReplyError::Session(error) => Self::Provisioning(ProvisioningCause(error)),
            SealReplyError::Decision(_) => Self::DeviceListUnavailable,
        }
    }
}

impl AcceptedProvisioning {
    /// R3 on every answer of one rotation (ADR 0025 section 9.7): the decision
    /// of `pigeon-crypto` on `answers` against the `DeviceList` this
    /// provisioning carried, with the keys of its `IdentityDoc`. Only
    /// [`R3Outcome::Confirmed`] carries the confirmation that
    /// [`AcceptedProvisioning::seal_confirmed_reply`] spends.
    ///
    /// # Errors
    ///
    /// [`SealReplyError::Session`] with [`ProvisioningError::AlreadySealed`]
    /// when the session was ended; [`SealReplyError::Decision`] with the error
    /// of `BoundProvisioning::decide_reply` otherwise.
    pub(crate) fn decide_reply(
        &self,
        answers: &FetchedAnswers,
    ) -> Result<R3Outcome, SealReplyError> {
        Ok(self
            .bound
            .as_ref()
            .ok_or(ProvisioningError::AlreadySealed)?
            .decide_reply(answers, &self.device_list_bytes, self.identity_doc.keys())?)
    }

    /// Seals the reply of kind "confirmed" (kind `0x01`: the device key and the
    /// grants) as the one reply of the linking (ADR 0025 sections 2.8.1 and
    /// 2.8.4). `confirmation` is the one [`Self::decide_reply`] returned, so a
    /// confirmed reply cannot be sealed without R3 on every answer.
    ///
    /// # Errors
    ///
    /// [`SealReplyError::Session`] with [`ProvisioningError::AlreadySealed`]
    /// when the session was already used or ended, and with the errors of
    /// `BoundProvisioning::seal_confirmed_reply` otherwise;
    /// [`SealReplyError::NotWritable`] when the reply does not fit.
    pub(crate) fn seal_confirmed_reply(
        &mut self,
        confirmation: SendReadyConfirmation,
        device_key: &DeviceAuthPublicKey,
        grants: &[WriteGrant],
    ) -> Result<Vec<u8>, SealReplyError> {
        let payload = write_reply(&ReplyBody::Confirmed { device_key, grants })
            .map_err(SealReplyError::NotWritable)?;
        Ok(self
            .bound
            .as_mut()
            .ok_or(ProvisioningError::AlreadySealed)?
            .seal_confirmed_reply(confirmation, &payload)?)
    }

    /// Seals the reply of kind "refused" (kind `0x02`: two bytes, no key and no
    /// grant) as the one reply of the linking.
    ///
    /// It runs no R3 and takes no list: the reply hands nothing over, and a
    /// fetch would make the refusal depend on the network. `pigeon-crypto`
    /// seals only the fixed padded body that is written here, so this method
    /// cannot seal a confirmed reply.
    ///
    /// # Errors
    ///
    /// [`SealReplyError::Session`] when the session was already used or ended;
    /// [`SealReplyError::NotWritable`] when the reply does not fit.
    pub(crate) fn seal_refused_reply(&mut self) -> Result<Vec<u8>, SealReplyError> {
        let payload = write_reply(&ReplyBody::Refused).map_err(SealReplyError::NotWritable)?;
        Ok(self
            .bound
            .as_mut()
            .ok_or(ProvisioningError::AlreadySealed)?
            .seal_refused_reply(&payload)?)
    }
}
