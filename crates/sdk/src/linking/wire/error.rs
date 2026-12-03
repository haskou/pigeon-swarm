// SPDX-License-Identifier: AGPL-3.0-only
//! Why device linking failed, on either side: the new device's invitation and
//! machine, and the existing device's offer and step four. No variant carries a
//! key, a nonce, a bundle or a blob.

use std::time::Duration;

use pigeon_crypto::{
    error::CryptoError, identity_records::linking_bundle::error::LinkingBundleError,
    session::linking::error::ProvisioningError,
};

use pigeon_crypto::clock::Clock;
use pigeon_new_device::LinkingError as PortError;

use super::reply::ReplyError;
use crate::{
    error::{CryptoCause, LinkingBundleCause, ProvisioningCause, TransportError, from_lower},
    linking_code::LinkingCodeError,
};

/// Everything device linking can fail with that both sides share: the new
/// device's invitation and machine, and the existing device's offer (checks E1
/// to E8) and step four. The send of E9 has its own [`crate::linking::SendError`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LinkingError {
    /// No node address was given to publish at.
    #[error("no node address was given")]
    NoNodeAddress,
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
    Bundle(LinkingBundleCause),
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
    /// The provisioning session refused (CB1 rules I1 to I4, a second seal).
    #[error(transparent)]
    Provisioning(ProvisioningCause),
    /// A key could not be derived or a session failed.
    #[error(transparent)]
    Crypto(CryptoCause),
    /// The reply decrypted on the pending session and then broke the strict
    /// reader (ADR 0025 section 2.8.4, A3), so only the temporary identity's
    /// holder can have sent it: the linking ends.
    #[error("the linking reply is not valid")]
    ReplyUnreadable(#[source] ReplyError),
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
    /// confirmed the account number (spec section 3.2, step 3): nothing was
    /// sent and the invitation stays open.
    #[error("confirm the account number before the reply is sent")]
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
    #[error("the linking reply could not be written")]
    ReplyNotWritable(#[source] ReplyError),
    /// The provisioning carries no grant for the mailbox of the existing device
    /// that sent it, so the reply has nowhere to go.
    #[error("the provisioning carries no grant for the sending device")]
    NoGrantForTheInitiator,
}

from_lower!(LinkingError {
    LinkingBundleError => Bundle(LinkingBundleCause),
    ProvisioningError => Provisioning(ProvisioningCause),
    CryptoError => Crypto(CryptoCause),
});

/// The SDK error of a port error: total, every variant has the one of the same
/// name and message.
pub(in crate::linking) fn sdk_error(error: PortError) -> LinkingError {
    match error {
        PortError::NoNodeAddress => LinkingError::NoNodeAddress,
        PortError::Code(code) => LinkingError::Code(code),
        PortError::PeerIdMismatch => LinkingError::PeerIdMismatch,
        PortError::ClockUnusable => LinkingError::ClockUnusable,
        PortError::Bundle(bundle) => LinkingError::Bundle(LinkingBundleCause(bundle)),
        PortError::Transport(transport) => LinkingError::Transport(transport),
        PortError::PollIntervalBelowFloor { minimum } => {
            LinkingError::PollIntervalBelowFloor { minimum }
        }
        PortError::Ended => LinkingError::Ended,
        PortError::CodeExpired => LinkingError::CodeExpired,
        PortError::CodeUnknownOrExpired => LinkingError::CodeUnknownOrExpired,
        PortError::BundleFromTheFuture => LinkingError::BundleFromTheFuture,
        PortError::BundleTooOld => LinkingError::BundleTooOld,
        PortError::AnotherDeviceAnswered => LinkingError::AnotherDeviceAnswered,
        PortError::NotConfirmed => LinkingError::NotConfirmed,
        PortError::NewDeviceOutOfOrder => LinkingError::NewDeviceOutOfOrder,
        PortError::NewDeviceKeys => LinkingError::NewDeviceKeys,
        PortError::MailboxRegistrationRefused => LinkingError::MailboxRegistrationRefused,
        PortError::DeviceListUnavailable => LinkingError::DeviceListUnavailable,
        PortError::NoGrantForTheInitiator => LinkingError::NoGrantForTheInitiator,
        PortError::Provisioning(session) => LinkingError::Provisioning(ProvisioningCause(session)),
        PortError::ReplyNotWritable(reply) => LinkingError::ReplyNotWritable(reply),
    }
}

/// The clock's time in milliseconds since the Unix epoch: the one reading of
/// `pigeon_new_device::now_ms`, with its error as the SDK's. Both sides stamp
/// and check bundle dates with it.
pub(in crate::linking) fn now_ms(clock: &dyn Clock) -> Result<u64, LinkingError> {
    pigeon_new_device::now_ms(clock).map_err(sdk_error)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    /// An error that wraps a reply error names only its own level in its
    /// `Display` and keeps the cause as its `source`, so a chain printer shows
    /// it once.
    #[test]
    fn an_error_that_wraps_a_reply_error_names_itself_and_leaves_it_to_the_source() {
        let table = [
            (
                "an unreadable reply",
                LinkingError::ReplyUnreadable(ReplyError::KeyNotCanonical),
                "the linking reply is not valid",
                ReplyError::KeyNotCanonical.to_string(),
            ),
            (
                "an unwritable reply",
                LinkingError::ReplyNotWritable(ReplyError::TooManyGrants),
                "the linking reply could not be written",
                ReplyError::TooManyGrants.to_string(),
            ),
        ];
        for (case, error, display, cause) in table {
            assert_eq!(error.to_string(), display, "{case}");
            assert_eq!(
                error.source().map(ToString::to_string),
                Some(cause),
                "{case}"
            );
        }
    }
}
