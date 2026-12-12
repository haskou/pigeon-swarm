// SPDX-License-Identifier: AGPL-3.0-only
//! Why the send of a linking offer failed (E9): the error of
//! [`ExistingDevice::send`](crate::linking::ExistingDevice::send) and
//! [`Profile::send_linking`](crate::Profile::send_linking). No variant carries
//! a key, a nonce, a seed or a blob.

use std::fmt;

use pigeon_crypto::{error::CryptoError, session::linking::error::ProvisioningError};

use super::{error::LinkingError, grants::GrantError, payload::PayloadWriteError};
use crate::{
    error::{SdkError, TransportError},
    profile::AuthorizationError,
};

/// The part of the own profile that [`SendError::OwnProfileUnreadable`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnProfilePart {
    /// The standing of this device (removed or on standby): the stored observed
    /// set or a kept record does not verify, or the store failed.
    Standing,
    /// What the send from a profile carries of this device: the seed does not
    /// open, the profile published no records or its kept list is not settled
    /// (ADR 0025 A9), or its own mailboxes cannot be read.
    Device,
    /// The write grants the account received: a store failure, or a sealed
    /// grant that does not open.
    ReceivedGrants,
    /// The accepted correspondents of this device: a store failure.
    Correspondents,
}

impl fmt::Display for OwnProfilePart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Standing => "the standing of this device",
            Self::Device => "what the provisioning carries of this device",
            Self::ReceivedGrants => "the received write grants of this account",
            Self::Correspondents => "the accepted correspondents of this device",
        })
    }
}

/// Everything the send of E9 can fail with. The errors the send shares with
/// the other steps (the age and the replay of the bundle, the node, the
/// session) come as [`SendError::Linking`]; every other variant is the send's
/// own. Nothing is put on any of them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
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
    /// A part of the own profile that the send reads could not be read, so
    /// nothing is put: a provisioning that left it out silently would hand the
    /// new device something that is not the account's. The text names the part
    /// only; the cause is the `source`, so a chain printer shows it once. It
    /// is an [`SdkError`], and absent for the received write grants, whose
    /// read fails with the profile's own error.
    #[error("{part} cannot be read")]
    OwnProfileUnreadable {
        /// What could not be read.
        part: OwnProfilePart,
        /// The failure of the read, when it is an [`SdkError`].
        #[source]
        source: Option<Box<SdkError>>,
    },
    /// The device's own `IdentityDoc` or `DeviceList` is empty or larger than a
    /// record may be, so no frame can carry it, or its `IdentityDoc` is not a
    /// valid record of the device's own account.
    #[error("an own record does not fit the provisioning frame")]
    OwnRecordUnusable,
    /// This open reads no mailbox node for one of the mailboxes of this device (it did not
    /// open its inbox, or the node it registered at did not accept the current mailbox
    /// version), so the grants the new device would hold name no node a contact could write
    /// at. Nothing is put; open the inbox first, then link.
    #[error("this open reads no mailbox node: open the inbox before linking a device")]
    NoMailboxNode,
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
            other => Self::unreadable(OwnProfilePart::Standing, Some(other)),
        }
    }

    /// The one send error of a part of the own profile that cannot be read:
    /// `cause` is the failure of the read, `None` where the read has none to
    /// give.
    pub(crate) fn unreadable(part: OwnProfilePart, cause: Option<SdkError>) -> Self {
        Self::OwnProfileUnreadable {
            part,
            source: cause.map(Box::new),
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_platform::error_chain::chain_text;

    use super::*;
    use crate::error::CryptoCause;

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
            SendError::OwnProfileUnreadable {
                part: OwnProfilePart::Standing,
                source: Some(Box::new(SdkError::ClockUnusable)),
            }
        );
    }

    #[test]
    fn an_unreadable_part_of_the_profile_names_the_part_and_keeps_its_cause() {
        let parts = [
            (
                OwnProfilePart::Standing,
                "the standing of this device cannot be read",
            ),
            (
                OwnProfilePart::Device,
                "what the provisioning carries of this device cannot be read",
            ),
            (
                OwnProfilePart::ReceivedGrants,
                "the received write grants of this account cannot be read",
            ),
            (
                OwnProfilePart::Correspondents,
                "the accepted correspondents of this device cannot be read",
            ),
        ];
        let cause = SdkError::ClockUnusable;
        for (part, text) in parts {
            let with_cause = SendError::unreadable(part, Some(cause.clone()));
            assert_eq!(with_cause.to_string(), text);
            assert_eq!(
                std::error::Error::source(&with_cause).map(ToString::to_string),
                Some(cause.to_string())
            );
            let without_cause = SendError::unreadable(part, None);
            assert_eq!(without_cause.to_string(), text);
            assert!(std::error::Error::source(&without_cause).is_none());
        }
    }

    #[test]
    fn the_chain_of_an_unreadable_part_shows_its_cause_once() {
        let cause = SdkError::ClockUnusable;
        let error = SendError::unreadable(OwnProfilePart::Device, Some(cause.clone()));
        let chain = chain_text(&error);
        assert_eq!(
            chain,
            format!("what the provisioning carries of this device cannot be read: {cause}")
        );
        assert_eq!(chain.matches(&cause.to_string()).count(), 1);
    }

    #[test]
    fn an_error_the_send_shares_with_the_other_steps_keeps_its_text_and_its_variant() {
        let crypto = SendError::from(CryptoError::Internal);
        assert_eq!(
            crypto,
            SendError::Linking(LinkingError::Crypto(CryptoCause(CryptoError::Internal)))
        );
        assert_eq!(
            crypto.to_string(),
            LinkingError::Crypto(CryptoCause(CryptoError::Internal)).to_string()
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
