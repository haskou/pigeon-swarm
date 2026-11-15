// SPDX-License-Identifier: AGPL-3.0-only
//! The mark of an identity change of a held contact (spec section 3.2,
//! "Verification", section 1 row "Identity change of a pinned contact"; flow
//! F09).
//!
//! An identity change is an `IdentityDoc` of the contact's account, signed by
//! its pinned identity key, that carries another post-quantum key. The contact
//! rules refuse such a record and keep refusing it: the pin never moves. This
//! module only decides whether a refused record **proves** such a change, so the
//! profile can mark the contact as changed. The decision is pure: the caller
//! reads the trust record before the acceptance and writes the mark after it.
//!
//! [`decide`] runs on **every** refusal of a received `IdentityDoc` for a held
//! contact, whatever the refusal was (a pin that changed, a version that is
//! not newer, an equivocation): `IdentityConflict::prove` has no version rule,
//! so an older conflicting record proves the change as well as a newer one. A
//! first sight has no pin and proves nothing (trust on first use). The steps,
//! cheapest first:
//!
//! 1. a contact already marked changed asks for no proof: nothing to write and
//!    no signature;
//! 2. the received bytes are decoded in canonical form, and a record that does
//!    not decode, or whose post-quantum key is the pinned key or the key the user
//!    last acknowledged, asks for no proof either (no signature);
//! 3. `IdentityConflict::prove` against the pinned keys of the held contact;
//!    only its `Ok` makes an [`IdentityChange`], never one of its errors and
//!    never step 2 alone.
//!
//! Cost (spec section 1 row 165): at most one `XEdDSA` check, no check of a
//! post-quantum signature and no hash per acceptance of a contact that is not
//! yet marked. The proof compares the record's account id and identity key with
//! the pinned ones byte for byte and never recomputes an account: under
//! `AccountId` v2 (spec section 3.13.7) the keys of a conflicting record do not
//! hash to its account. A fold of several answers proves at most once
//! (`fold.rs`).
//!
//! [`SendGate`] is what the mark means for a send (spec section 3.2 and section
//! 3.6.6 item 3): a verified contact marked changed gets no send, an unverified
//! one gets the send and a warning. An identity change never clears the
//! Verified bit, so the block holds until the user reconfirms.

use std::fmt;

use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;
use pigeon_proto::identity_records::{IdentityDoc, Signed};
use pigeon_store::correspondents::trust::{PqKeyBytes, TrustRecord};

use super::StoredContact;
use crate::error::SdkError;

/// What the trust state of a contact lets a send to it do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendGate {
    /// No identity change is marked: the send goes on as before.
    Clear,
    /// The contact is marked changed and the user never verified it: the send
    /// goes on and its report carries a warning.
    Warn,
}

impl SendGate {
    /// The gate of the trust record `record` (`None`: unverified, not changed).
    /// Reads the record only: no hash, no signature, no safety number.
    ///
    /// # Errors
    ///
    /// [`SdkError::VerifiedIdentityChanged`] for a verified contact marked
    /// changed.
    pub(crate) fn of(record: Option<&TrustRecord>) -> Result<Self, SdkError> {
        match record {
            Some(record) if record.conflict().is_some() => {
                if record.verified() {
                    Err(SdkError::VerifiedIdentityChanged)
                } else {
                    Ok(Self::Warn)
                }
            }
            _ => Ok(Self::Clear),
        }
    }

    /// Whether a send through this gate carries the warning of spec section
    /// 3.2 (`SendReport::identity_changed`).
    pub(crate) const fn warns(self) -> bool {
        matches!(self, Self::Warn)
    }

    /// The error of a send whose served records were refused, from `gate`, the
    /// gate read after that refusal: the block when the contact is verified and
    /// marked changed (the refused records may be the ones that marked it),
    /// else `refused` as it is. A gate that could not be read keeps `refused`:
    /// the send fails either way.
    pub(crate) fn block_or(gate: &Result<Self, SdkError>, refused: SdkError) -> SdkError {
        match gate {
            Err(SdkError::VerifiedIdentityChanged) => SdkError::VerifiedIdentityChanged,
            _ => refused,
        }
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
    /// The state `record` stands for; no record is unverified and not changed.
    pub(crate) fn of(record: Option<&'record TrustRecord>) -> Self {
        Self {
            changed: record.is_some_and(|record| record.conflict().is_some()),
            acknowledged: record.and_then(TrustRecord::acknowledged),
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
    let pinned = held.identity_pq().as_bytes();
    if key == pinned || known.acknowledged == Some(key) {
        return None;
    }
    IdentityConflict::prove(received, held.identity_doc().keys())
        .ok()
        .map(|proof| IdentityChange::proven(&proof))
}

#[cfg(test)]
mod tests;
