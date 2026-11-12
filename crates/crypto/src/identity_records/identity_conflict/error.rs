// SPDX-License-Identifier: AGPL-3.0-only
//! Why a record proves no identity conflict. No variant carries a key, a
//! signature, an account id or a byte of the record.

use pigeon_proto::identity_records::RecordEncodingError;
use thiserror::Error;

/// Why [`IdentityConflict::prove`](super::IdentityConflict::prove) found no
/// conflict in a record.
///
/// The variants are in the order of the checks (the steps of
/// [`IdentityConflict::prove`](super::IdentityConflict::prove)). Every refusal
/// before [`Self::InvalidSignature`] costs no signature check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdentityConflictError {
    /// Step 1: the bytes are not one canonical `IdentityDoc` within the size
    /// cap and the exact field lengths (`pigeon-proto`).
    #[error("the record is not a canonical identity document")]
    Encoding(#[from] RecordEncodingError),
    /// Steps 2 and 4: the record names another account, or its identity key
    /// does not hash to the pinned account.
    #[error("the record is not one of the pinned account")]
    WrongAccount,
    /// Steps 3 and 5: the identity key is not in canonical form, or the PQ key
    /// does not have its exact length.
    #[error("a key of the record is not in canonical form")]
    InvalidKey,
    /// Step 6: the record carries the pinned PQ key, so it is no conflict; it
    /// is an ordinary record for `VerifiedIdentityDoc::verify`.
    #[error("the record carries the pinned post-quantum key")]
    SamePqKey,
    /// Steps 8 and 9: the classical signature is not a valid `XEdDSA`
    /// signature of the pinned identity key, or its scalar is not canonical.
    #[error("the classical signature of the record does not verify")]
    InvalidSignature,
}
