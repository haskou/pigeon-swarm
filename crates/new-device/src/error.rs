// SPDX-License-Identifier: AGPL-3.0-only
//! The errors of the ports of this crate. None names a store type, and no
//! variant carries a key, a seed, a nonce, a bundle or a blob.

use std::{error::Error, fmt, sync::Arc, time::Duration};

use pigeon_core::padding::PaddingError;
use pigeon_crypto::{
    identity_records::linking_bundle::error::LinkingBundleError, mailbox_proof::MailboxProofError,
    secret_payload::SecretPayloadError, session::linking::error::ProvisioningError,
    write_grant::WriteGrantError,
};
use pigeon_proto::directory::ErrorCode as DirectoryErrorCode;
use pigeon_proto::mailbox_v1::ErrorCode;

/// The error that a transport adapter met, kept whole so that the cause chain
/// of a failed connection or request stays walkable and printable.
///
/// It prints as the error it holds and its [`Error::source`] is the source of
/// that error, so a chain shows each level once. Two causes are equal only when
/// one is a clone of the other: an adapter error has no value equality.
#[derive(Debug, Clone)]
pub struct TransportCause(Arc<dyn Error + Send + Sync + 'static>);

impl TransportCause {
    /// Keeps `error` as the cause of a transport failure.
    #[must_use]
    pub fn new(error: impl Error + Send + Sync + 'static) -> Self {
        Self(Arc::new(error))
    }

    /// The held error, for a caller that tells its kind (`downcast_ref`).
    #[must_use]
    pub fn inner(&self) -> &(dyn Error + Send + Sync + 'static) {
        &*self.0
    }
}

impl fmt::Display for TransportCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl Error for TransportCause {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}

impl PartialEq for TransportCause {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for TransportCause {}

/// Why a node connection or request failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The node address is not a multiaddr ending in `/p2p/<peer-id>`.
    #[error("the node address is not a multiaddr ending in /p2p/<peer-id>")]
    InvalidAddress,
    /// The transport could not be built.
    #[error("cannot build the transport")]
    Build(#[source] TransportCause),
    /// The connection could not be opened, or the node authenticated as
    /// another peer.
    #[error("cannot connect to the node")]
    Connect(#[source] TransportCause),
    /// A request failed on the wire, or could not be put together.
    #[error("the request failed")]
    Request(#[source] TransportCause),
    /// No answer within the time limit.
    #[error("the node did not answer in time")]
    TimedOut,
    /// A proof of the mailbox protocol could not be built.
    #[error("cannot build the proof")]
    Proof(#[source] MailboxProofError),
    /// The node refused the request. `DENIED` is one answer for every refusal
    /// of a proof or a record (ADR 0021 section 2.3), so it names no reason.
    #[error("the node refused the request: {0:?}")]
    Rejected(ErrorCode),
    /// The `Put` timestamp is outside the node's replay window. The node's
    /// time lets the caller correct its clock offset (ADR 0021 section 2.5
    /// step 4); it says nothing about any mailbox.
    #[error("the node refused the write timestamp; the node time is {node_time_ms} ms")]
    TimestampRefused {
        /// The node's time, milliseconds since the Unix epoch.
        node_time_ms: u64,
    },
    /// The node answered with a message of the wrong kind.
    #[error("the node answered with an unexpected message")]
    UnexpectedResponse,
    /// The directory protocol refused the request (ADR 0014 section 2.2).
    #[error("the node refused the directory request: {code:?}")]
    DirectoryRefused {
        /// Why.
        code: DirectoryErrorCode,
        /// The floor the node holds; present only with `Stale`.
        current: Option<u64>,
    },
}

impl TransportError {
    /// A failure to build the transport, with `cause` as its source.
    #[must_use]
    pub fn build(cause: impl Error + Send + Sync + 'static) -> Self {
        Self::Build(TransportCause::new(cause))
    }

    /// A failure to open the connection, with `cause` as its source.
    #[must_use]
    pub fn connect(cause: impl Error + Send + Sync + 'static) -> Self {
        Self::Connect(TransportCause::new(cause))
    }

    /// A failed request, with `cause` as its source.
    #[must_use]
    pub fn request(cause: impl Error + Send + Sync + 'static) -> Self {
        Self::Request(TransportCause::new(cause))
    }
}

/// Why a code could not be read or built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkingCodeError {
    /// The text is not a valid linking code. It names no reason and carries no
    /// part of the input (ADR 0025 section 2.4, parser rule 6).
    #[error("this is not a valid linking code")]
    NotALinkingCode,
    /// The node address cannot go into a code: it is not a canonical multiaddr
    /// of 1 to 255 bytes ending in `/p2p/<peer id>`.
    #[error("the node address cannot be written into a linking code")]
    InvalidNodeAddress,
}

/// Why a reply cannot be written or was refused. No variant carries reply
/// bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    /// The version byte is not the one reply version (ADR 0025 section 2.8.4).
    #[error("the linking reply has an unknown version")]
    UnknownVersion,
    /// The kind byte is neither "confirmed" nor "refused".
    #[error("the linking reply has an unknown kind")]
    UnknownKind,
    /// The reply ends before a field or a grant does.
    #[error("the linking reply is truncated")]
    Truncated,
    /// Bytes remain after the last grant, or after the kind of a refusal (a
    /// refused reply is exactly version and kind).
    #[error("the linking reply has bytes after its last field")]
    TrailingBytes,
    /// The permanent device key is not a canonical public key.
    #[error("the linking reply key is not a canonical device key")]
    KeyNotCanonical,
    /// The grants are not in strictly ascending order of network id, which
    /// also forbids two grants for one network.
    #[error("the linking reply grants are not in strictly ascending network order")]
    GrantsNotAscending,
    /// A grant record is not canonical.
    #[error(transparent)]
    Grant(#[from] WriteGrantError),
    /// More grants than the one-byte count holds.
    #[error("the linking reply has more grants than its count holds")]
    TooManyGrants,
    /// The reply does not fit the largest padded size.
    #[error(transparent)]
    Padding(#[from] PaddingError),
    /// The secret buffer refused a write.
    #[error(transparent)]
    Payload(#[from] SecretPayloadError),
}

/// What the ports of the new device's linking fail with: the part of the
/// `pigeon-sdk` linking error that a port can return, with no store type in
/// it. The SDK keeps its own, larger enum, with the same variant names and
/// messages, and converts both ways.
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
    /// The wait between two reads of the temporary queue is below the protocol
    /// floor (spec section 4.5, "Reading the own mailbox"); nothing was read.
    #[error("the poll interval is below the floor of {} ms", minimum.as_millis())]
    PollIntervalBelowFloor {
        /// The floor.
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
    /// Provisionings of two different accounts passed the checks N1 to N5 on
    /// one invitation (ADR 0025 section 2.8.3, N6): the invitation ends and
    /// accepts neither.
    #[error("two different accounts answered the linking invitation")]
    AnotherDeviceAnswered,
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
    /// The answers of the node rotation do not confirm the reply (R3): no node
    /// answered, none returned a list of the account that verifies at the
    /// carried version or newer, a node served another list for a version
    /// (a fork), or the rotation was cut short.
    #[error("no node returned a usable device list of the account")]
    DeviceListUnavailable,
    /// The provisioning carries no grant for the mailbox of the existing device
    /// that sent it, so the reply has nowhere to go.
    #[error("the provisioning carries no grant for the sending device")]
    NoGrantForTheInitiator,
    /// The temporary session of the provisioning refused to seal the reply: it
    /// was used or ended, or the initiator is not the active holder of its id
    /// in the list.
    #[error(transparent)]
    Provisioning(#[from] ProvisioningError),
    /// The reply could not be written (its grants break the layout, or it does
    /// not fit the largest padded size).
    #[error("the linking reply could not be written")]
    ReplyNotWritable(#[source] ReplyError),
}

#[cfg(test)]
mod tests;
