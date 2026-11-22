// SPDX-License-Identifier: AGPL-3.0-only
//! Why a linking invitation failed. No variant carries a key, a nonce, a
//! bundle or a blob.

use std::time::Duration;

use pigeon_crypto::{
    error::CryptoError, identity_records::linking_bundle::error::LinkingBundleError,
    session::linking::error::ProvisioningError,
};

use super::{grants::GrantError, payload::PayloadWriteError, reply::ReplyError};
use crate::{
    error::{SdkError, TransportError},
    linking_code::LinkingCodeError,
    profile::AuthorizationError,
};

/// Everything device linking can fail with, on the new device's invitation and
/// on the existing device's checks E1 to E9.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkingError {
    /// No node address was given to publish at.
    #[error("no node address was given")]
    NoNodeAddress,
    /// The password confirmation does not serve this account or device (spec
    /// section 3.2, step 2). Nothing was sent.
    #[error(transparent)]
    Authorization(#[from] AuthorizationError),
    /// The node address cannot go into a linking code (ADR 0025 section 2.4):
    /// it is not a canonical multiaddr of 1 to 255 bytes ending in
    /// `/p2p/<peer-id>`.
    #[error(transparent)]
    Code(#[from] LinkingCodeError),
    /// The node proved another peer id than the address names (ADR 0025
    /// section 2.7, E2). Nothing was sent on that connection.
    #[error("the node did not prove the peer id of its address")]
    PeerIdMismatch,
    /// The clock reads a time before 1970 or one that does not fit 64 bits of
    /// milliseconds, so no bundle can be stamped.
    #[error("the clock cannot give a time for the bundle")]
    ClockUnusable,
    /// The temporary bundle could not be made.
    #[error(transparent)]
    Bundle(#[from] LinkingBundleError),
    /// A node refused a request or could not be reached.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The wait between two reads of the temporary queue is below the protocol
    /// floor (spec section 4.5, "Reading the own mailbox"); nothing was read.
    #[error("the poll interval is below the floor of {} ms", minimum.as_millis())]
    PollIntervalBelowFloor {
        /// The floor, [`crate::messenger::MIN_RECEIVE_POLL_INTERVAL`].
        minimum: Duration,
    },
    /// The invitation is over (closed, cancelled, expired, or a restart
    /// failed); its values are wiped and it cannot be used again.
    #[error("the linking invitation is over")]
    Ended,
    /// The two minutes of the code are over: it must not be shown any more
    /// (ADR 0025 section 2.6.3). The invitation still reads during the grace.
    #[error("the linking code has expired")]
    CodeExpired,
    /// The node does not hold a bundle for the code: the code has expired or
    /// is unknown (ADR 0025 section 2.7, E3). The node says no more than that.
    #[error("the linking code has expired or is unknown")]
    CodeUnknownOrExpired,
    /// The bundle says it was made more than the clock window in the future of
    /// this device's clock (ADR 0025 section 2.7, E6; value LV9).
    #[error("the linking bundle is dated in the future")]
    BundleFromTheFuture,
    /// The bundle is older than the invitation, its grace and the clock window
    /// (ADR 0025 section 2.7, E6), so a node is serving a stale bundle.
    #[error("the linking bundle is too old")]
    BundleTooOld,
    /// This device already provisioned that temporary account in the last
    /// minutes (ADR 0025 section 2.7, E7).
    #[error("this device already sent its account to that linking code")]
    AlreadyProvisioned,
    /// A linking is pending on this device (ADR 0025 section 2.8.4): finish or
    /// cancel it first.
    #[error("finish or cancel the linking in progress")]
    LinkingInProgress,
    /// The check code the user typed is not the one of the fetched bundle (ADR
    /// 0025 section 2.7, E8).
    #[error("the check code does not match")]
    CheckCodeMismatch,
    /// Provisionings of two different accounts passed the checks N1 to N5 on
    /// one invitation (ADR 0025 section 2.8.3, N6): the invitation ends and
    /// accepts neither.
    #[error("two different accounts answered the linking invitation")]
    AnotherDeviceAnswered,
    /// The device's own `IdentityDoc` or `DeviceList` is empty or larger than a
    /// record may be, so no frame can carry it, or its `IdentityDoc` is not a
    /// valid record of the device's own account.
    #[error("an own record does not fit the provisioning frame")]
    OwnRecordUnusable,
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
    /// The grants cannot be put in a provisioning.
    #[error(transparent)]
    Grants(#[from] GrantError),
    /// The payload could not be written.
    #[error(transparent)]
    Payload(#[from] PayloadWriteError),
    /// The provisioning session refused (CB1 rules I1 to I4, a second seal).
    #[error(transparent)]
    Provisioning(#[from] ProvisioningError),
    /// A key could not be derived or a session failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The reply decrypted on the pending session and then broke the strict
    /// reader (ADR 0025 section 2.8.4, A3), so only the temporary identity's
    /// holder can have sent it: the linking ends.
    #[error("the linking reply is not valid: {0}")]
    ReplyUnreadable(ReplyError),
    /// The reply decrypted on the pending session under a header claim other
    /// than the all-zero one of a temporary identity, which has no PQ key (ADR
    /// 0025 section 2.8.4): one reply has one header, so the linking ends.
    #[error("the linking reply header claims a post-quantum key")]
    ReplyClaimNotTemporary,
    /// The reply offers the temporary device key as the permanent one (A7).
    #[error("the linking reply offers the temporary device key")]
    ReplyKeyIsTemporary,
    /// The reply key is already in the account's join: active, standby or
    /// revoked (A7).
    #[error("the linking reply offers a device key the account already knows")]
    ReplyKeyKnown,
    /// The reply carries a grant for a network the account's `IdentityDoc`
    /// does not list (A8).
    #[error("the linking reply carries a grant for a network the account is not in")]
    ReplyGrantForUnknownNetwork,
    /// The new device was asked to send its reply before the local user
    /// confirmed the safety number (spec section 3.2, step 3): nothing was
    /// sent and the invitation stays open.
    #[error("confirm the safety number before the reply is sent")]
    NotConfirmed,
    /// A step of the new device's linking was called in the wrong state (no
    /// provisioning accepted yet, or the linking is over).
    #[error("the linking is not in the state this step needs")]
    NewDeviceOutOfOrder,
    /// The pre-activation keys of the new device (device key, root key, mailbox
    /// keys) could not be made or read. Nothing was sent.
    #[error("the keys of the new device could not be prepared")]
    NewDeviceKeys,
    /// A node refused the registration of the new device's own mailbox, also
    /// after one rotation.
    #[error("the node refused the mailbox registration of the new device")]
    MailboxRegistrationRefused,
    /// No node returned a `DeviceList` of the account that verifies and is not
    /// older than the one the provisioning carried (R3 needs a fresh list).
    #[error("no node returned a usable device list of the account")]
    DeviceListUnavailable,
    /// The reply could not be written (its grants break the layout, or it does
    /// not fit the largest padded size).
    #[error("the linking reply could not be written: {0}")]
    ReplyNotWritable(ReplyError),
    /// The provisioning carries no grant for the mailbox of the existing device
    /// that sent it, so the reply has nowhere to go.
    #[error("the provisioning carries no grant for the sending device")]
    NoGrantForTheInitiator,
}

impl LinkingError {
    /// The linking error of a standing refusal of the profile: its one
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
