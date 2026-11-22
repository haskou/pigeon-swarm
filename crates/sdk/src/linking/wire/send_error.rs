// SPDX-License-Identifier: AGPL-3.0-only
//! Why the send of a linking offer failed (E9): the error of
//! [`ExistingDevice::send`](crate::linking::ExistingDevice::send) and
//! [`Profile::send_linking`](crate::Profile::send_linking). No variant carries
//! a key, a nonce, a seed or a blob.

use pigeon_crypto::{error::CryptoError, session::linking::error::ProvisioningError};

use super::{error::LinkingError, grants::GrantError, payload::PayloadWriteError};
use crate::{
    error::{SdkError, TransportError},
    profile::AuthorizationError,
};

/// Everything the send of E9 can fail with. The errors the send shares with
/// the other steps (the age and the replay of the bundle, the node, the
/// session) come as [`SendError::Linking`]; every other variant is the send's
/// own. Nothing is put on any of them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// The password confirmation does not serve this account or device (spec
    /// section 3.2, step 2). Nothing was sent.
    #[error(transparent)]
    Authorization(#[from] AuthorizationError),
    /// The profile given to the send is not the profile of the sending device:
    /// another account or another device id than its `OwnDevice`, so its
    /// removed state would say nothing about that device.
    #[error("the profile is not the one of the sending device")]
    ProfileOfAnotherDevice,
    /// This device was removed from its account (ADR 0027 section 2.4): it
    /// sends no provisioning, nothing is put.
    #[error("this device was removed from its account")]
    OwnDeviceRemoved,
    /// This device's own key is on standby: a larger key holds its device id
    /// in the lists its profile kept (ADR 0011 section 2.6, merge list, point
    /// 4). Step four would refuse the linking, so nothing is put and no seed
    /// is sent (spec section 3.8.6, E7a).
    #[error("this device is on standby: it links no device")]
    OwnKeyStandby,
    /// The standing of this device (removed or on standby) could not be read
    /// from its profile (the stored observed set or a kept record does not
    /// verify, or the store failed): nothing is put.
    #[error("the standing of this device cannot be read: {0}")]
    OwnStandingUnreadable(Box<SdkError>),
    /// What the send from a profile carries could not be read from it
    /// (`Profile::send_linking`): the seed does not open, the profile published
    /// no records or its kept list is not settled (ADR 0025 A9), or its own
    /// mailboxes cannot be read. Nothing is put.
    #[error("the profile cannot give what the provisioning carries: {0}")]
    OwnDeviceUnreadable(Box<SdkError>),
    /// The write grants the account received could not be read from the
    /// profile (a store failure, or a sealed grant that does not open). Nothing
    /// is put: a provisioning that left them out silently would leave the new
    /// device unable to write to those mailboxes with nothing to say why.
    #[error("the received write grants of this account cannot be read")]
    ReceivedGrantsUnreadable,
    /// The accepted correspondents of this device could not be read from its
    /// profile (a store failure): nothing is put, because a provisioning that
    /// silently left the set out would give the new device a set that is not
    /// the account's.
    #[error("the accepted correspondents of this device cannot be read: {0}")]
    OwnCorrespondentsUnreadable(Box<SdkError>),
    /// The device's own `IdentityDoc` or `DeviceList` is empty or larger than a
    /// record may be, so no frame can carry it, or its `IdentityDoc` is not a
    /// valid record of the device's own account.
    #[error("an own record does not fit the provisioning frame")]
    OwnRecordUnusable,
    /// The grants cannot be put in a provisioning.
    #[error(transparent)]
    Grants(#[from] GrantError),
    /// The payload could not be written.
    #[error(transparent)]
    Payload(#[from] PayloadWriteError),
    /// An error the send shares with the other steps of the linking.
    #[error(transparent)]
    Linking(#[from] LinkingError),
}

/// A crypto failure of the sealing is the shared [`LinkingError::Crypto`].
impl From<CryptoError> for SendError {
    fn from(error: CryptoError) -> Self {
        Self::Linking(error.into())
    }
}

/// A refusal of the provisioning session is the shared
/// [`LinkingError::Provisioning`].
impl From<ProvisioningError> for SendError {
    fn from(error: ProvisioningError) -> Self {
        Self::Linking(error.into())
    }
}

/// A node that refuses or cannot be reached is the shared
/// [`LinkingError::Transport`].
impl From<TransportError> for SendError {
    fn from(error: TransportError) -> Self {
        Self::Linking(error.into())
    }
}

impl SendError {
    /// The send error of a standing refusal of the profile: its one
    /// removed-state refusal (ADR 0027 section 2.4) or its one linking rule
    /// for a standby key (ADR 0011 section 2.6, merge list, point 4).
    pub(crate) fn of_standing_refusal(refusal: SdkError) -> Self {
        match refusal {
            SdkError::OwnDeviceRemoved => Self::OwnDeviceRemoved,
            SdkError::OwnKeyStandby => Self::OwnKeyStandby,
            other => Self::OwnStandingUnreadable(Box::new(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_removed_refusal_of_the_profile_is_the_removed_error_of_the_send() {
        assert_eq!(
            SendError::of_standing_refusal(SdkError::OwnDeviceRemoved),
            SendError::OwnDeviceRemoved
        );
    }

    #[test]
    fn a_standby_refusal_of_the_profile_is_the_standby_error_of_the_send() {
        assert_eq!(
            SendError::of_standing_refusal(SdkError::OwnKeyStandby),
            SendError::OwnKeyStandby
        );
    }

    #[test]
    fn any_other_failure_to_read_the_standing_keeps_its_cause() {
        assert_eq!(
            SendError::of_standing_refusal(SdkError::ClockUnusable),
            SendError::OwnStandingUnreadable(Box::new(SdkError::ClockUnusable))
        );
    }

    #[test]
    fn an_error_the_send_shares_with_the_other_steps_keeps_its_text_and_its_variant() {
        let crypto = SendError::from(CryptoError::Internal);
        assert_eq!(
            crypto,
            SendError::Linking(LinkingError::Crypto(CryptoError::Internal))
        );
        assert_eq!(
            crypto.to_string(),
            LinkingError::Crypto(CryptoError::Internal).to_string()
        );
        let transport = SendError::from(TransportError::TimedOut);
        assert_eq!(
            transport,
            SendError::Linking(LinkingError::Transport(TransportError::TimedOut))
        );
        assert_eq!(
            SendError::from(LinkingError::LinkingInProgress).to_string(),
            LinkingError::LinkingInProgress.to_string()
        );
    }
}
