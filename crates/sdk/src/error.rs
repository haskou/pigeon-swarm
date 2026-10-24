// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the `sdk`. No variant carries a key, a seed, a plaintext or a
//! blob.

use pigeon_core::{contact::ContactError, error::CoreError};
use pigeon_crypto::error::{
    AlreadyDisplayed, ConfirmError, CryptoError, DirectoryError, RecordError,
};
use pigeon_net::directory::{ErrorCode as DirectoryErrorCode, RecordKind};
use pigeon_proto::mailbox::ErrorCode;
use pigeon_store::error::StoreError;

/// Why a node connection or request failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The node address is not a multiaddr ending in `/p2p/<peer-id>`.
    #[error("the node address is not a multiaddr ending in /p2p/<peer-id>")]
    InvalidAddress,
    /// The transport could not be built.
    #[error("cannot build the transport: {0}")]
    Build(String),
    /// The connection could not be opened, or the node authenticated as
    /// another peer.
    #[error("cannot connect to the node: {0}")]
    Connect(String),
    /// A request failed on the wire.
    #[error("the request failed: {0}")]
    Request(String),
    /// No answer within the time limit.
    #[error("the node did not answer in time")]
    TimedOut,
    /// A message of the mailbox protocol could not be built.
    #[error("cannot build the proof: {0}")]
    Proof(String),
    /// The node refused the request.
    #[error("the node refused the request: {0:?}")]
    Rejected(ErrorCode),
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

/// Everything the messenger can fail with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SdkError {
    /// The domain layer refused (bad card, bad seed, crypto failure).
    #[error(transparent)]
    Core(#[from] CoreError),
    /// The contact card is not valid.
    #[error(transparent)]
    Contact(#[from] ContactError),
    /// A cryptographic operation of the mailbox key failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// A signed record of a peer (`IdentityDoc`, `DeviceList`) was refused by
    /// its verifier.
    #[error(transparent)]
    PeerRecord(#[from] RecordError),
    /// A record of this account's own, stored by the profile or just signed
    /// for it, was refused by the verifier receivers apply. It has its own
    /// variant, apart from [`SdkError::PeerRecord`], because the failure is
    /// ours and not a peer's: the bytes are ones this device signed, so a
    /// failure means the stored copy is corrupted or was tampered with, or the
    /// local signer built a record that receivers would refuse. A caller must
    /// not treat it as a peer misbehaving (no contact to flag, nothing to
    /// retry against another node). It carries only the verifier's reason,
    /// never record bytes or keys.
    #[error("a record of this account's own does not verify: {0}")]
    OwnRecordInvalid(RecordError),
    /// The node served, for the version a contact already holds, a record
    /// other than the held one, and its signatures verify: two records signed
    /// for one version (ADR 0014 section 2.9).
    #[error("the node served another {kind:?} signed for the version already held")]
    PeerEquivocation {
        /// The kind of the record.
        kind: RecordKind,
    },
    /// The device bundle of a peer, or its one-time prekey, was refused by its
    /// verifier, or the `DeviceList` does not list the device as active.
    #[error(transparent)]
    PeerBundle(#[from] DirectoryError),
    /// The profile could not give or take its records.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The node connection failed.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The seed was already shown once (spec section 3.5).
    #[error(transparent)]
    SeedAlreadyDisplayed(#[from] AlreadyDisplayed),
    /// The seed cannot be confirmed before it was displayed.
    #[error(transparent)]
    SeedConfirmation(#[from] ConfirmError),
    /// The node accepted the first records but does not serve them back.
    #[error("the node does not serve back the records that were published")]
    NotServedBack,
    /// The operating-system random source failed.
    #[error("the operating-system random source failed")]
    RandomSource,
    /// No message arrived within the time limit.
    #[error("no message arrived in time")]
    NothingReceived,
}
