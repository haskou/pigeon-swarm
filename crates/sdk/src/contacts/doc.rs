// SPDX-License-Identifier: AGPL-3.0-only
//! The `IdentityDoc` of an answer, decided against the one a contact holds
//! (ADR 0014 section 2.9, ADR 0011 section 2.6).
//!
//! The held bytes again cost no signature: the comparison comes first. Another
//! document is verified with the rules of `peer::verify_identity_doc` (the very
//! function, not a copy). A refusal here does not stop the `DeviceList` of the
//! same answer when the contact is held: the caller routes the list under the
//! keys of the held document ([`super::accept`]).

use pigeon_crypto::{
    account::AccountId, error::RecordError, identity_records::identity_doc::VerifiedIdentityDoc,
};

use super::{StoredContact, accept::Source};
use crate::{
    error::{RecordCause, SdkError},
    peer::{HeldIdentityDoc, verify_identity_doc},
};

/// An `IdentityDoc` a contact holds after an acceptance.
pub(super) struct AcceptedDoc {
    /// The document, verified.
    pub(super) doc: VerifiedIdentityDoc,
    /// Its signed bytes.
    pub(super) bytes: Vec<u8>,
    /// Whether it is another document than the held one.
    pub(super) replaces_held: bool,
}

impl AcceptedDoc {
    /// The document the contact holds, standing in for the received one.
    pub(super) fn held(held: &StoredContact) -> Self {
        Self {
            doc: held.identity_doc.clone(),
            bytes: held.identity_doc_bytes.clone(),
            replaces_held: false,
        }
    }
}

/// Decides the received `IdentityDoc` `bytes` of `account_id` for the contact
/// `held` (`None`: a first sight).
///
/// # Errors
///
/// [`SdkError::PeerRecord`] when the document does not verify, is older than the
/// held one (not for [`Source::Attached`] and [`Source::Resolved`], where the held document stands
/// in once the received one verified), or carries another post-quantum key than the
/// pinned one; [`SdkError::PeerEquivocation`] when another document is signed for
/// the held version.
pub(super) fn route_doc(
    source: Source,
    held: Option<&StoredContact>,
    account_id: &AccountId,
    bytes: &[u8],
) -> Result<AcceptedDoc, SdkError> {
    let Some(held) = held else {
        return Ok(AcceptedDoc {
            doc: verify_identity_doc(bytes, account_id, None, None)?,
            bytes: bytes.to_vec(),
            replaces_held: true,
        });
    };
    if bytes == held.identity_doc_bytes {
        return Ok(AcceptedDoc::held(held));
    }
    let known = HeldIdentityDoc::new(held.identity_doc.version(), &held.identity_doc_bytes);
    match verify_identity_doc(bytes, account_id, Some(&held.identity_pq), Some(known)) {
        Ok(doc) => Ok(AcceptedDoc {
            doc,
            bytes: bytes.to_vec(),
            replaces_held: true,
        }),
        // Always an older one: at the held version the same bytes returned above, and other bytes
        // are an equivocation.
        Err(SdkError::PeerRecord(RecordCause(RecordError::NotNewer { .. })))
            if matches!(source, Source::Attached | Source::Resolved) =>
        {
            // The version check runs before the signatures, so the older document has not been
            // verified yet: both signatures and the pinned key are checked before the held one
            // stands in for it (ADR 0011 sections 2.6 and 2.8).
            VerifiedIdentityDoc::verify(bytes, account_id, Some(&held.identity_pq), None)?;
            Ok(AcceptedDoc::held(held))
        }
        Err(refused) => Err(refused),
    }
}
