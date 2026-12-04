// SPDX-License-Identifier: AGPL-3.0-only
//! The mark of an identity change of a held contact (spec section 3.2, "Verification"; flow F09).
//!
//! An identity change is an `IdentityDoc` of the contact's account with another post-quantum key,
//! signed by the pinned identity key. The contact rules refuse it and the pin never moves; this
//! module decides, purely, whether a refused record proves a change, so the profile can mark the
//! contact. [`decide`] runs on every refusal of an `IdentityDoc` for a held contact. A contact
//! already marked, and a record that does not decode canonically or carries the pinned or
//! acknowledged post-quantum key, ask no proof; otherwise only the `Ok` of
//! `IdentityConflict::prove` makes an [`IdentityChange`]. The proof never recomputes an account:
//! under `AccountId` v2 (spec section 3.13.7) the keys of a conflicting record do not hash to its
//! account.
//!
//! The send gate of a contact marked changed is `pigeon_core::contacts::trust::send_gate` (ADR
//! 0025 section 10, "Verification"). Further reasoning: ADR 0011 section 2.8.

use std::fmt;

use pigeon_core::contacts::trust::{PqKeyBytes, SendGate, TrustRead};
use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;
use pigeon_proto::identity_records::{IdentityDoc, Signed};

use super::StoredContact;
use crate::error::SdkError;

/// The error of a send whose served records were refused, from `gate`, the gate read after that
/// refusal: the block when the contact is verified and marked changed (the refused records may be
/// the ones that marked it), else `refused` as it is. A gate that could not be read keeps
/// `refused`: the send fails either way.
pub(crate) fn block_or(gate: &Result<SendGate, SdkError>, refused: SdkError) -> SdkError {
    match gate {
        Err(SdkError::VerifiedIdentityChanged) => SdkError::VerifiedIdentityChanged,
        _ => refused,
    }
}

/// What the trust record of a held contact says before an acceptance: whether
/// the contact is already marked changed, and the changed key the user last
/// acknowledged. Public keys only; its `Debug` prints no key byte.
#[derive(Clone, Copy, Default)]
pub(crate) struct KnownTrust<'record> {
    changed: bool,
    acknowledged: Option<&'record PqKeyBytes>,
}

impl fmt::Debug for KnownTrust<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KnownTrust")
            .field("changed", &self.changed)
            .field("acknowledged", &self.acknowledged.is_some())
            .finish()
    }
}

impl<'record> KnownTrust<'record> {
    /// The state `read` stands for; no record is unverified and not changed.
    pub(crate) fn of(read: &'record TrustRead) -> Self {
        Self {
            changed: read.changed(),
            acknowledged: read.acknowledged(),
        }
    }

    /// The same state once a change was proven: a later answer of the same fold
    /// asks for no proof (`fold.rs`).
    pub(crate) const fn marked(self) -> Self {
        Self {
            changed: true,
            ..self
        }
    }
}

/// A proven identity change of a held contact: the post-quantum key that a
/// valid classical signature of the pinned identity key carried. Built only by
/// [`decide`], from an `IdentityConflict` it proved; it is never a pin.
pub(crate) struct IdentityChange {
    conflicting_key: Box<PqKeyBytes>,
}

impl IdentityChange {
    /// The conflicting post-quantum key, which the trust record keeps as the
    /// mark.
    pub(crate) fn conflicting_key(&self) -> &PqKeyBytes {
        &self.conflicting_key
    }

    /// The change `proof` shows.
    fn proven(proof: &IdentityConflict) -> Self {
        Self {
            conflicting_key: Box::new(*proof.conflicting_pq_key_bytes()),
        }
    }
}

/// Whether the `IdentityDoc` `received`, which the contact rules refused for the
/// held contact `held`, proves an identity change (see the module
/// documentation for the steps).
pub(crate) fn decide(
    known: KnownTrust<'_>,
    held: &StoredContact,
    received: &[u8],
) -> Option<IdentityChange> {
    if known.changed {
        return None;
    }
    let decoded = Signed::<IdentityDoc>::decode(received).ok()?;
    let key = &*decoded.fields.identity_pq_public_key;
    let pinned = held.identity_pq_crypto().as_bytes();
    if key == pinned || known.acknowledged == Some(key) {
        return None;
    }
    IdentityConflict::prove(received, held.identity_doc_crypto().keys())
        .ok()
        .map(|proof| IdentityChange::proven(&proof))
}

#[cfg(test)]
mod tests;
