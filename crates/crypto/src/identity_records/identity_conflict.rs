// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of an identity conflict: an `IdentityDoc` of a pinned account,
//! signed by its pinned identity key, that carries another PQ key (user
//! decision U1 of 2026-11-07, option A; ADR 0012 section 2.8, "Proof of an
//! identity conflict"; ADR 0011 section 2.6, "Which keys verify").
//!
//! The `AccountId` commits to both identity keys (spec section 3.13.7), so such a
//! record is inconsistent by construction: its keys do not hash to its
//! `account_id`, because its PQ key is foreign.
//! [`VerifiedIdentityDoc::verify`](super::identity_doc::VerifiedIdentityDoc::verify)
//! refuses it at the `AccountId` step (`WrongAccount`) before any signature
//! work, and keeps doing so: a pinned PQ key is never replaced. The meaning of
//! a proof: the pinned classical identity key signed a conflicting PQ key, so
//! that classical key is broken; the conversation stays blocked and nothing is
//! re-pinned. [`IdentityConflict::prove`]
//! is a separate reader of the same bytes, not a mode of `dual_verify`. It shows
//! only that the holder of the account's identity key signed identity material
//! that conflicts with the pin, and nothing else:
//!
//! - it rests on the classical signature alone and never checks the ML-DSA-87
//!   signature, because its key is the one in question;
//! - it never returns a verified record, an [`AccountKeys`] or a PQ public key,
//!   and it takes the pinned keys by reference, so it cannot re-pin;
//! - it costs at most one `XEdDSA` check, and nothing on every refusal before
//!   the signature (steps 1 to 8 of [`IdentityConflict::prove`]).
//!
//! **Custom construction** (flagged for security review): the classical-only
//! proof is the user-signed exception to the rule that a verifier requires both
//! signatures (ADR 0012 section 2.8). A quantum forger of `XEdDSA` could raise
//! a false conflict, which blocks a conversation (availability) and never
//! adopts a key (`docs/security/threat-model.md` section 2.12, "False identity
//! conflict"). It is for a client that holds the pin; a node caller would need
//! a gated entry (`crate::signature_gate`) of its own.

pub mod error;

use core::fmt;

use pigeon_proto::identity_records::{IdentityDoc, IdentityRecordFields};

use self::error::IdentityConflictError;
use super::{AccountKeys, RecordCodec};
use crate::account::AccountId;
use crate::dual_signature::classical_signature_holds;
use crate::identity::IdentityPublicKey;
use crate::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};

/// Evidence that the identity key pinned for an account signed an
/// `IdentityDoc` carrying a PQ key other than the pinned one. Public data.
///
/// Built only by [`Self::prove`]: the fields are private and there is no
/// conversion, `Default` or `Clone`. It names the account, the version of the
/// conflicting record and the bytes of the conflicting PQ key (to recognise a
/// conflict the user already acknowledged); it hands out no key that a caller
/// could verify with or pin.
pub struct IdentityConflict {
    account_id: AccountId,
    version: u64,
    conflicting_pq: IdentityPqPublicKey,
}

impl IdentityConflict {
    /// Proves that `bytes`, an `IdentityDoc` of the account `pinned` names,
    /// carries a PQ key other than the pinned one under a valid classical
    /// signature of the pinned identity key.
    ///
    /// `pinned` holds the keys the caller pinned for the account: an
    /// [`AccountKeys`] comes only from a verified `IdentityDoc` or the
    /// account's own seed, so its `AccountId` is the hash of its two identity
    /// keys. No pin, no proof. The record's own `AccountId` is never computed
    /// again: its keys do not hash to it (module documentation), and a
    /// recompute would refuse every conflict.
    ///
    /// The checks, cheapest first, nothing hashed or verified before the
    /// canonical form (ADR 0011 section 2.6, record check list, steps 1 to 5
    /// and the classical half of step 7):
    ///
    /// 1. one canonical `IdentityDoc` within the size cap, with every exact
    ///    field length (the ML-DSA-87 signature too, which is never verified);
    /// 2. its `account_id` is the pinned account (a compare, no hash);
    /// 3. its identity key is in canonical form;
    /// 4. that key is the pinned key (a byte compare, no hash);
    /// 5. its PQ key has the exact length;
    /// 6. its PQ key differs from the pinned one, before any signature work;
    /// 7. the signed bytes are rebuilt from the decoded values under the fixed
    ///    `IdentityDoc` domain, never taken from the received bytes;
    /// 8. the classical scalar is canonical (`s < L`);
    /// 9. the `XEdDSA` signature verifies under the pinned identity key.
    ///
    /// No version rule (record check list, step 6): under the label
    /// `pigeon.identity-pq.v2` no record of the account, at any version, may
    /// carry another PQ key, so an older conflicting record proves the
    /// conflict as well as a newer one. Never ML-DSA-87.
    ///
    /// # Errors
    ///
    /// The first check that fails, as an [`IdentityConflictError`]:
    /// [`IdentityConflictError::SamePqKey`] for a record with the pinned PQ key,
    /// which is no conflict.
    #[must_use = "a proof that is dropped marks nothing"]
    pub fn prove(bytes: &[u8], pinned: &AccountKeys) -> Result<Self, IdentityConflictError> {
        let signed = <IdentityDoc as RecordCodec>::decode(bytes)?;
        let fields = &signed.fields;
        if fields.account_id() != pinned.account_id().as_bytes() {
            return Err(IdentityConflictError::WrongAccount);
        }
        let identity = IdentityPublicKey::from_serialized(&fields.identity_public_key)
            .map_err(|_| IdentityConflictError::InvalidKey)?;
        if identity != *pinned.identity_public_key() {
            return Err(IdentityConflictError::OtherIdentityKey);
        }
        let conflicting_pq =
            IdentityPqPublicKey::from_bytes(fields.identity_pq_public_key.as_slice())
                .map_err(|_| IdentityConflictError::InvalidKey)?;
        if conflicting_pq == *pinned.identity_pq_public_key() {
            return Err(IdentityConflictError::SamePqKey);
        }
        let message = fields.signed_message()?;
        // Under the pinned key, not the record's: step 4 made them equal, and
        // the proof must not depend on that.
        if !classical_signature_holds(
            pinned.identity_public_key(),
            &message,
            signed.signature.classical(),
        ) {
            return Err(IdentityConflictError::InvalidSignature);
        }
        Ok(Self {
            account_id: *pinned.account_id(),
            version: fields.version(),
            conflicting_pq,
        })
    }

    /// The pinned account whose identity key signed the conflicting record.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The version of the conflicting record (any version proves the
    /// conflict; see [`Self::prove`]).
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The 2 592 bytes of the conflicting PQ key. The ML-DSA-87 public key
    /// encoding is one-to-one, so the bytes identify the key: a caller keeps
    /// them to recognise a conflict the user already acknowledged. They are
    /// never a pin: the pin stays the key of the verified `IdentityDoc`.
    #[must_use]
    pub fn conflicting_pq_key_bytes(&self) -> &[u8; PQ_PUBLIC_KEY_LEN] {
        self.conflicting_pq.as_bytes()
    }
}

/// The account and the version only: the 2 592 key bytes are noise in a log.
impl fmt::Debug for IdentityConflict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityConflict")
            .field("account_id", &self.account_id)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
