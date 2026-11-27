// SPDX-License-Identifier: AGPL-3.0-only
//! What the three identity records share (the trait, the signatures, the
//! `Signed` pair, the structural helpers) and the `IdentityDoc`. The
//! `DeviceList` values are in `device_fields`, the `Profile` values in
//! `profile_fields`.
//!
//! The record types hold plain bytes: no type here checks a curve point or a
//! signature (that is `pigeon-crypto`'s job). [`IdentityRecordFields::validate`]
//! is the one place the structural rules live; encoding, decoding and the
//! signed message all go through it.

use std::fmt;

use super::IDENTITY_DOC_DOMAIN;
use super::error::{RecordEncodingError, RecordField};
use super::extensions::{KNOWN_IDENTITY_DOC_EXTENSIONS, RecordExtras};
use super::layout;
use super::limits::{
    ACCOUNT_ID_BYTES, CLASSICAL_SIGNATURE_BYTES, IDENTITY_PQ_PUBLIC_KEY_BYTES,
    IDENTITY_PUBLIC_KEY_BYTES, MAX_NETWORK_ID_BYTES, MAX_NETWORKS, POST_QUANTUM_SIGNATURE_BYTES,
};

/// What the three records have in common: a signing domain, the account and
/// version they are bound to (ADR 0011 §2.1), the structural rules and the
/// bytes both signatures cover.
pub trait IdentityRecordFields {
    /// The record's signing domain (ADR 0011 §2.2), also the ML-DSA context.
    const DOMAIN: &'static [u8];

    /// The extension types this record kind knows (spec §3.12.2 V23): an
    /// unknown one marked critical refuses the record.
    const KNOWN_EXTENSION_TYPES: &'static [u32];

    /// The account the record belongs to.
    fn account_id(&self) -> &[u8; ACCOUNT_ID_BYTES];

    /// The record version; a verifier refuses one equal to or lower than the
    /// one it knows (spec §3.1).
    fn version(&self) -> u64;

    /// The record's capabilities and extensions (spec §3.10.3).
    fn extras(&self) -> &RecordExtras;

    /// The extras a writer carries from `replaced`, the extras of the record of
    /// this kind it replaces: every unknown capability and every unknown
    /// non-critical extension, byte-exact (spec §3.10.3, writer carry-forward).
    #[must_use]
    fn carried_from(replaced: &RecordExtras) -> RecordExtras
    where
        Self: Sized,
    {
        replaced.carried_forward(Self::KNOWN_EXTENSION_TYPES)
    }

    /// Checks every structural rule of the record.
    ///
    /// # Errors
    ///
    /// The first rule the values break.
    fn validate(&self) -> Result<(), RecordEncodingError>;

    /// `domain || layout`: the exact bytes both signatures cover, rebuilt from
    /// the values (ADR 0011 §2.1). Validates first, so a message is only ever
    /// built for a record that could be encoded.
    ///
    /// # Errors
    ///
    /// The first structural rule the values break.
    fn signed_message(&self) -> Result<Vec<u8>, RecordEncodingError>;
}

/// The two signatures of a record, with their exact lengths. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordSignature {
    classical: [u8; CLASSICAL_SIGNATURE_BYTES],
    post_quantum: Box<[u8; POST_QUANTUM_SIGNATURE_BYTES]>,
}

impl RecordSignature {
    /// Both signatures, already at their exact lengths.
    #[must_use]
    pub const fn new(
        classical: [u8; CLASSICAL_SIGNATURE_BYTES],
        post_quantum: Box<[u8; POST_QUANTUM_SIGNATURE_BYTES]>,
    ) -> Self {
        Self {
            classical,
            post_quantum,
        }
    }

    /// Both signatures from received slices.
    ///
    /// # Errors
    ///
    /// [`RecordEncodingError::FieldLength`] unless `classical` is 64 bytes and
    /// `post_quantum` 4 627 bytes (a missing second signature is refused here).
    pub fn from_slices(classical: &[u8], post_quantum: &[u8]) -> Result<Self, RecordEncodingError> {
        let classical =
            exact::<CLASSICAL_SIGNATURE_BYTES>(classical, RecordField::ClassicalSignature)?;
        let post_quantum =
            exact::<POST_QUANTUM_SIGNATURE_BYTES>(post_quantum, RecordField::PostQuantumSignature)?;
        Ok(Self::new(classical, Box::new(post_quantum)))
    }

    /// The `XEdDSA` signature.
    #[must_use]
    pub const fn classical(&self) -> &[u8; CLASSICAL_SIGNATURE_BYTES] {
        &self.classical
    }

    /// The ML-DSA-87 signature.
    #[must_use]
    pub fn post_quantum(&self) -> &[u8; POST_QUANTUM_SIGNATURE_BYTES] {
        &self.post_quantum
    }
}

/// Lengths only: signature bytes in a log are noise.
impl fmt::Debug for RecordSignature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordSignature")
            .field("classical_len", &self.classical.len())
            .field("post_quantum_len", &self.post_quantum.len())
            .finish()
    }
}

/// A record's values together with its two signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed<F> {
    /// The signed values.
    pub fields: F,
    /// The signatures over `fields.signed_message()`.
    pub signature: RecordSignature,
}

/// The id of a network, 1 to 255 bytes (the length rule of spec §3.6.4).
/// Ordered byte-wise, which is the order of `IdentityDoc::network_ids`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkId(Vec<u8>);

impl NetworkId {
    /// A network id from its bytes.
    ///
    /// # Errors
    ///
    /// [`RecordEncodingError::FieldLength`] for an empty id or one over 255 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, RecordEncodingError> {
        if bytes.is_empty() || bytes.len() > MAX_NETWORK_ID_BYTES {
            return Err(RecordEncodingError::FieldLength {
                field: RecordField::NetworkId,
                len: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// The id bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// `IdentityDoc` (spec §3.1): the account's two public keys and its networks.
///
/// The ML-DSA key sits inside the signed bytes, so the classical identity
/// signature covers it (ADR 0012 §2.8): this record is where a verifier takes
/// the PQ key from. It holds no pointer: the device list and the bundles are
/// found from the account id and the device id (ADR 0011
/// §2.6).
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityDoc {
    /// `SHA-256("pigeon.account-id.v2" || identity_public_key || 0x87 ||
    /// pq_key_hash)`, over both identity keys (spec §3.13.7).
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// Monotonic version.
    pub version: u64,
    /// Canonical identity public key (checked by `pigeon-crypto`).
    pub identity_public_key: [u8; IDENTITY_PUBLIC_KEY_BYTES],
    /// ML-DSA-87 identity public key.
    pub identity_pq_public_key: Box<[u8; IDENTITY_PQ_PUBLIC_KEY_BYTES]>,
    /// The networks that list the identity: strictly ascending, at most
    /// [`MAX_NETWORKS`].
    pub network_ids: Vec<NetworkId>,
    /// Capabilities and extensions (spec §3.10.3).
    pub extras: RecordExtras,
}

/// No key bytes: account prefix, version and network count.
impl fmt::Debug for IdentityDoc {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityDoc")
            .field("account_id", &AccountPrefix(&self.account_id))
            .field("version", &self.version)
            .field("networks", &self.network_ids.len())
            .field("extras", &self.extras)
            .finish_non_exhaustive()
    }
}

impl IdentityRecordFields for IdentityDoc {
    const DOMAIN: &'static [u8] = IDENTITY_DOC_DOMAIN;
    const KNOWN_EXTENSION_TYPES: &'static [u32] = KNOWN_IDENTITY_DOC_EXTENSIONS;

    fn account_id(&self) -> &[u8; ACCOUNT_ID_BYTES] {
        &self.account_id
    }

    fn version(&self) -> u64 {
        self.version
    }

    fn extras(&self) -> &RecordExtras {
        &self.extras
    }

    fn validate(&self) -> Result<(), RecordEncodingError> {
        check_count(
            self.network_ids.len(),
            MAX_NETWORKS,
            RecordField::NetworkIds,
        )?;
        check_strictly_ascending(&self.network_ids, RecordField::NetworkIds)?;
        self.extras
            .check_critical_known(Self::KNOWN_EXTENSION_TYPES)
    }

    fn signed_message(&self) -> Result<Vec<u8>, RecordEncodingError> {
        self.validate()?;
        Ok(layout::identity_doc(self))
    }
}

/// The first four bytes of an account id, as hex (enough to tell records apart
/// in a log; the id is public).
pub(super) struct AccountPrefix<'a>(pub(super) &'a [u8; ACCOUNT_ID_BYTES]);

impl fmt::Debug for AccountPrefix<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0[..4] {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str("..")
    }
}

/// `bytes` as an array of exactly `N` bytes.
pub(super) fn exact<const N: usize>(
    bytes: &[u8],
    field: RecordField,
) -> Result<[u8; N], RecordEncodingError> {
    bytes
        .try_into()
        .map_err(|_| RecordEncodingError::FieldLength {
            field,
            len: bytes.len(),
        })
}

pub(super) fn check_count(
    count: usize,
    max: usize,
    field: RecordField,
) -> Result<(), RecordEncodingError> {
    if count > max {
        return Err(RecordEncodingError::TooManyEntries { field, count, max });
    }
    Ok(())
}

/// Strictly ascending: sorted and without duplicates, so a list has one order.
pub(super) fn check_strictly_ascending<T: Ord>(
    items: &[T],
    field: RecordField,
) -> Result<(), RecordEncodingError> {
    if items.windows(2).all(|pair| pair[0] < pair[1]) {
        Ok(())
    } else {
        Err(RecordEncodingError::NotInCanonicalOrder { field })
    }
}
