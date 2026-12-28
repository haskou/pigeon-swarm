// SPDX-License-Identifier: AGPL-3.0-only
//! The long-lived node keys at rest (ADR 0031 sections 5.1, 5.2, 5.5 and 5.8):
//! the operator key, the sealed node key files of the node secret, of the
//! identity seed and of the `pnet` key, and the node hedge key `NHK` (ADR 0013
//! rows 11, 12, 37 to 40, 44 and 45).
//!
//! The key blocks, their seal and their hedged rows live in
//! `pigeon_crypto_primitives::node_keys`; this module adds the slot (the file
//! kind and the [`NodeInstance`]), the file layout and its refusals
//! (`node_keys/file.rs`), and the process context of rows 39 and 40. A new node
//! secret or identity seed leaves only sealed, and every function that draws,
//! builds, seals or opens takes the [`NodeCharter`], so only a crate that can
//! mint one (the node) reaches it (ADR 0004 section 3). Details: ADR 0013
//! section 3.9, `node_keys.rs`.

use pigeon_crypto_primitives::node_keys as primitive;
use pigeon_node_charter::NodeCharter;
use pigeon_platform::clock::Clock;
use pigeon_platform::locked_memory::LockedBytes;
use pigeon_proto::identity_records::NetworkId;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;
use crate::random::nonzero_block;
use crate::random::process_context::{Counted, PROCESS, ProcessContext};
use crate::secret::Secret;

mod file;

use file::{Kind, Slot};

/// The operator key (ADR 0031 section 5.1 rule 5): the block of the primitive
/// layer, which makes its AES-256-GCM key and its hedge key `OHK` inside each
/// seal and open. Zeroized on drop; no `Debug`, `Display`, `Serialize`,
/// `Clone`, `PartialEq`, `Default`, byte exit or conversion from bytes.
pub struct OperatorKey(primitive::OperatorKey);

impl ZeroizeOnDrop for OperatorKey {}

/// The node secret of one network (ADR 0031 section 2, ADR 0013 row 39), built
/// only by [`open_node_secret`]: the one input of [`NodeHedgeKey::derive`] and
/// of a new identity seed. Zeroized on drop; no byte exit.
pub struct NodeSecret(primitive::NodeSecret);

impl ZeroizeOnDrop for NodeSecret {}

/// The node hedge key `NHK` of one network (ADR 0013 section 3.2 and row 11),
/// built only by [`NodeHedgeKey::derive`]; the `S` of the challenge nonce (row
/// 12), of the identity seed (row 40) and of the admission token (row 45).
/// Zeroized on drop; no byte exit.
pub struct NodeHedgeKey(primitive::NodeHedgeKey);

impl ZeroizeOnDrop for NodeHedgeKey {}

/// The identity seed of one network (ADR 0031 section 5.5 requirement 1): a
/// locked block written in place by [`open_identity_seed`], consumed once by
/// [`NodeIdentitySeed::with_keypair_bytes`]. Zeroized on drop; no `Debug`,
/// `Display`, `Serialize`, `Clone`, `PartialEq`, `Eq` or `Default`.
pub struct NodeIdentitySeed(Secret<[u8; 32]>);

impl ZeroizeOnDrop for NodeIdentitySeed {}

/// The `pnet` key of a private network (ADR 0031 section 5.8): a locked block
/// written in place by [`open_network_key`], the only producer, consumed once
/// by [`NetworkKey::with_pnet_key_bytes`]. Zeroized on drop; no `Debug`,
/// `Display`, `Serialize`, `Clone`, `PartialEq`, `Eq` or `Default`.
pub struct NetworkKey(Secret<[u8; 32]>);

impl ZeroizeOnDrop for NetworkKey {}

/// The instance a node key file belongs to (ADR 0031 section 5.2): the public
/// instance (`n = 0`) or a private network (its id, 1 to 255 bytes). Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeInstance {
    /// The public instance.
    Public,
    /// A private network.
    Private(NetworkId),
}

/// The bytes of a sealed node key file, `63 + n` long (ADR 0031 section 5.2),
/// for the exclusive create of `pigeon-platform`. Holds no plaintext.
pub struct SealedNodeFile(Vec<u8>);

/// Why a node key could not be read, sealed or opened (ADR 0031 sections 5.1
/// and 5.2). Carries no key bytes and no file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NodeKeyFileError {
    /// The file is longer than the read limit, 319 bytes (ADR 0031 section
    /// 5.2), the cap of the platform reader.
    #[error("the node key file is longer than {limit} bytes", limit = file::READ_LIMIT)]
    TooLong,
    /// The file is shorter than the header fields it names.
    #[error("the node key file is shorter than its header")]
    Truncated,
    /// The format version is outside the window `[1, 1]`.
    #[error("the node key file has an unsupported format version")]
    UnsupportedVersion,
    /// The kind byte is not a kind.
    #[error("the node key file has an unknown kind")]
    UnknownKind,
    /// The kind byte is the reserved `0x04`.
    #[error("the node key file has a reserved kind")]
    ReservedKind,
    /// The kind is not the kind of the slot.
    #[error("the node key file is of another kind than its slot")]
    KindMismatch,
    /// The network id length is not allowed for the kind.
    #[error("the node key file has a network id length its kind does not allow")]
    NetworkIdNotAllowed,
    /// The network id is not the network of the slot.
    #[error("the node key file belongs to another network than its slot")]
    NetworkMismatch,
    /// The file is not exactly `63 + n` bytes.
    #[error("the node key file does not have the length of its kind")]
    WrongLength,
    /// The tag does not verify: another operator key, or a changed byte.
    #[error("the node key file does not authenticate")]
    TagMismatch,
    /// The operator key file holds 32 zero bytes.
    #[error("the operator key is all zero")]
    AllZeroOperatorKey,
    /// The clock reads before 1970 on the first hedged value of the process.
    #[error("the clock is before the Unix epoch")]
    ClockBeforeEpoch,
    /// An internal step failed (unreachable in practice).
    #[error("an internal step of the node keys failed")]
    Internal,
}

/// Fills `block` with a new operator key for the host command (ADR 0031
/// section 5.1 rule 1, ADR 0013 row 44): the aborting operating-system draw,
/// an all-zero block aborts. No [`OperatorKey`] is built on this path.
pub fn draw_operator_key(_charter: &NodeCharter, block: &mut LockedBytes<32>) {
    nonzero_block(block.bytes_mut());
}

impl OperatorKey {
    /// The key of the operator key file block that the platform reader filled;
    /// the block is copied in place and wiped when dropped here.
    ///
    /// # Errors
    ///
    /// [`NodeKeyFileError::AllZeroOperatorKey`] when every byte is zero.
    pub fn from_file_block(
        _charter: &NodeCharter,
        block: LockedBytes<32>,
    ) -> Result<Self, NodeKeyFileError> {
        let key = primitive::OperatorKey::from_file_bytes(block.bytes());
        // The reader's block is wiped here, as soon as its bytes are copied.
        drop(block);
        key.map(Self)
            .map_err(|primitive::AllZeroKey| NodeKeyFileError::AllZeroOperatorKey)
    }
}

impl NodeInstance {
    /// The name part of the instance's files (ADR 0031 section 5.2): `public`,
    /// or the lowercase hex SHA-256 of the network id (64 characters).
    #[must_use]
    pub fn locator(&self) -> String {
        match self {
            Self::Public => String::from("public"),
            Self::Private(network_id) => crate::hex::encode(&Sha256::digest(network_id.as_bytes())),
        }
    }

    /// The network id, empty for the public instance.
    fn network_id(&self) -> &[u8] {
        match self {
            Self::Public => &[],
            Self::Private(network_id) => network_id.as_bytes(),
        }
    }
}

impl SealedNodeFile {
    /// The bytes to write.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A new node secret of `instance` (ADR 0013 row 39), sealed under `key`: the
/// only producer of a node secret. The process start time comes from `clock`.
///
/// # Errors
///
/// [`NodeKeyFileError::ClockBeforeEpoch`] on the first value of a process
/// whose clock reads before 1970, [`NodeKeyFileError::Internal`] (unreachable).
pub fn seal_new_node_secret(
    _charter: &NodeCharter,
    key: &OperatorKey,
    instance: &NodeInstance,
    clock: &dyn Clock,
) -> Result<SealedNodeFile, NodeKeyFileError> {
    let slot = Slot::new(Kind::NodeSecret, instance);
    let context = process_context(Counted::NodeSecret, clock)?;
    let body = key
        .0
        .seal_new_node_secret(&slot.aad(), &context, instance.network_id())
        .map_err(|_| NodeKeyFileError::Internal)?;
    Ok(SealedNodeFile(slot.file(&body)))
}

/// A new identity seed of `instance` (ADR 0013 row 40), hedged with the `NHK`
/// of `node_secret` and sealed under `key`: the only producer of a seed.
///
/// # Errors
///
/// As [`seal_new_node_secret`].
pub fn seal_new_identity_seed(
    _charter: &NodeCharter,
    key: &OperatorKey,
    node_secret: &NodeSecret,
    instance: &NodeInstance,
    clock: &dyn Clock,
) -> Result<SealedNodeFile, NodeKeyFileError> {
    let slot = Slot::new(Kind::IdentitySeed, instance);
    let context = process_context(Counted::NodeIdentitySeed, clock)?;
    let body = key
        .0
        .seal_new_identity_seed(&node_secret.0, &slot.aad(), &context, instance.network_id())
        .map_err(|_| NodeKeyFileError::Internal)?;
    Ok(SealedNodeFile(slot.file(&body)))
}

/// Opens the node secret file of `instance` (ADR 0031 section 5.2): every
/// structural refusal comes before the AEAD, whose AAD is built from the slot.
///
/// # Errors
///
/// The refusals of `node_keys/file.rs` in their fixed order, then
/// [`NodeKeyFileError::TagMismatch`].
pub fn open_node_secret(
    _charter: &NodeCharter,
    key: &OperatorKey,
    instance: &NodeInstance,
    bytes: &[u8],
) -> Result<NodeSecret, NodeKeyFileError> {
    let slot = Slot::new(Kind::NodeSecret, instance);
    let body = slot.body_of(bytes)?;
    key.0
        .open_node_secret(&slot.aad(), body)
        .map(NodeSecret)
        .map_err(open_error)
}

/// Opens the identity seed file of `instance` into a locked block, as
/// [`open_node_secret`]; after a failed tag no seed exists.
///
/// # Errors
///
/// As [`open_node_secret`].
pub fn open_identity_seed(
    _charter: &NodeCharter,
    key: &OperatorKey,
    instance: &NodeInstance,
    bytes: &[u8],
) -> Result<NodeIdentitySeed, NodeKeyFileError> {
    open_block(key, &Slot::new(Kind::IdentitySeed, instance), bytes).map(NodeIdentitySeed)
}

/// Opens the `pnet` key file of the private network `network` into a locked
/// block, as [`open_node_secret`]. It takes a [`NetworkId`] and no
/// [`NodeInstance`]: the public instance has no such key.
///
/// # Errors
///
/// As [`open_node_secret`].
pub fn open_network_key(
    _charter: &NodeCharter,
    key: &OperatorKey,
    network: &NetworkId,
    bytes: &[u8],
) -> Result<NetworkKey, NodeKeyFileError> {
    let instance = NodeInstance::Private(network.clone());
    open_block(key, &Slot::new(Kind::Pnet, &instance), bytes).map(NetworkKey)
}

/// Seals `block` as the `pnet` key file of `network`, for the tests: the only
/// sealer of a `pnet` key, and no product build compiles it (ADR 0031 section
/// 5.8). The block is wiped here.
///
/// # Errors
///
/// [`NodeKeyFileError::Internal`] (unreachable).
#[cfg(feature = "test-support")]
#[inline(never)]
pub fn seal_network_key_for_tests(
    _charter: &NodeCharter,
    key: &OperatorKey,
    network: &NetworkId,
    block: LockedBytes<32>,
) -> Result<SealedNodeFile, NodeKeyFileError> {
    let instance = NodeInstance::Private(network.clone());
    let slot = Slot::new(Kind::Pnet, &instance);
    let body = key.0.seal_network_key_for_tests(&slot.aad(), block.bytes());
    drop(block);
    body.map(|body| SealedNodeFile(slot.file(&body)))
        .map_err(|_| NodeKeyFileError::Internal)
}

impl NodeHedgeKey {
    /// `NHK` of `node_secret` (ADR 0013 row 11): plain HKDF, no `R`.
    #[must_use]
    pub fn derive(_charter: &NodeCharter, node_secret: &NodeSecret) -> Self {
        Self(primitive::NodeHedgeKey::derive(&node_secret.0))
    }

    /// The challenge nonce of row 12 for the process `context`, from a fresh `R`.
    pub(crate) fn challenge_nonce(&self, context: &[u8; 16]) -> [u8; 32] {
        self.0.challenge_nonce(context)
    }

    /// The admission token of row 45 for the process `context`, from a fresh
    /// `R`, written into `out`.
    pub(crate) fn admission_token_into(&self, context: &[u8; 16], out: &mut [u8; 32]) {
        self.0.admission_token_into(context, out);
    }

    /// The bytes, for the canary scans (`canary_bytes`).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_bytes(&self) -> &[u8; 32] {
        self.0.test_bytes()
    }
}

impl NodeSecret {
    /// The bytes, for the canary scans (`canary_bytes`).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_bytes(&self) -> &[u8; 32] {
        self.0.test_bytes()
    }
}

impl NodeIdentitySeed {
    /// Hands the 32 seed bytes to `build` once (for
    /// `Keypair::ed25519_from_bytes`) and wipes them when `build` returns; the
    /// borrow cannot outlive the call (ADR 0031 section 5.5 requirement 1).
    pub fn with_keypair_bytes<R>(self, build: impl FnOnce(&mut [u8; 32]) -> R) -> R {
        let mut seed = self;
        build(seed.0.fill_in_place())
    }
}

impl NetworkKey {
    /// Hands the 32 key bytes to `build` once (for the `pnet` transport) and
    /// wipes them when `build` returns; the borrow cannot outlive the call, a
    /// copy that `build` makes can.
    pub fn with_pnet_key_bytes<R>(self, build: impl FnOnce(&[u8; 32]) -> R) -> R {
        build(self.0.expose())
    }
}

/// The 16-byte process context of row 39 or 40: the process start time from
/// `clock` and the next value of the row's own counter.
fn process_context(row: Counted, clock: &dyn Clock) -> Result<[u8; 16], NodeKeyFileError> {
    PROCESS
        .next_context(row, clock)
        .map(ProcessContext::to_bytes)
        .map_err(|error| match error {
            CryptoError::ClockBeforeEpoch => NodeKeyFileError::ClockBeforeEpoch,
            _ => NodeKeyFileError::Internal,
        })
}

/// The opened block of the file of `slot`: the structural refusals first, then
/// the AEAD; after a failed tag no block is returned.
fn open_block(
    key: &OperatorKey,
    slot: &Slot<'_>,
    bytes: &[u8],
) -> Result<Secret<[u8; 32]>, NodeKeyFileError> {
    let body = slot.body_of(bytes)?;
    let mut block = Secret::zeroed();
    key.0
        .open_block_into(&slot.aad(), body, block.fill_in_place())
        .map_err(open_error)?;
    Ok(block)
}

/// The open error of the primitive layer as a file error.
fn open_error(error: primitive::OpenError) -> NodeKeyFileError {
    match error {
        primitive::OpenError::TagMismatch => NodeKeyFileError::TagMismatch,
        primitive::OpenError::Internal => NodeKeyFileError::Internal,
    }
}

#[cfg(test)]
mod clock_tests;
#[cfg(test)]
mod tests;
