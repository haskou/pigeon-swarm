// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the `sdk`. No variant carries a key, a seed, a plaintext or a
//! blob.

use pigeon_core::{contact::ContactError, error::CoreError};
use pigeon_crypto::error::CryptoError;
use pigeon_proto::mailbox::ErrorCode;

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
    /// The node connection failed.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The operating-system random source failed.
    #[error("the operating-system random source failed")]
    RandomSource,
    /// No message arrived within the time limit.
    #[error("no message arrived in time")]
    NothingReceived,
}
