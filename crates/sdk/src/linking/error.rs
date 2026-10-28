// SPDX-License-Identifier: AGPL-3.0-only
//! Why a linking invitation failed. No variant carries a key, a nonce, a
//! bundle or a blob.

use pigeon_crypto::{
    error::CryptoError, identity_records::linking_bundle::error::LinkingBundleError,
    session::linking::error::ProvisioningError,
};

use super::{grants::GrantError, payload::PayloadWriteError, reply::ReplyError};
use crate::{error::TransportError, linking_code::LinkingCodeError};

/// Everything device linking can fail with, on the new device's invitation and
/// on the existing device's checks E1 to E9.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    Bundle(#[from] LinkingBundleError),
    /// A node refused a request or could not be reached.
    #[error(transparent)]
    Transport(#[from] TransportError),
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
    /// The code was pasted as text, so the check code must be typed, not
    /// confirmed by eye (spec section 3.2).
    #[error("type the check code the new device shows")]
    TypedCheckCodeRequired,
    /// Provisionings of two different accounts passed the checks N1 to N5 on
    /// one invitation (ADR 0025 section 2.8.3, N6): the invitation ends and
    /// accepts neither.
    #[error("two different accounts answered the linking invitation")]
    AnotherDeviceAnswered,
    /// The device's own `IdentityDoc` or `DeviceList` is empty or larger than a
    /// record may be, so no frame can carry it.
    #[error("an own record does not fit the provisioning frame")]
    OwnRecordUnusable,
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
}
