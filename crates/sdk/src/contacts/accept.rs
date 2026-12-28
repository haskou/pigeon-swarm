// SPDX-License-Identifier: AGPL-3.0-only
//! The rules that decide whether the records a node served, or a sender
//! attached, are accepted for a contact (module documentation of [`super`]).
//!
//! [`accept_from`] is the one function every received `DeviceList` goes through
//! on a contact path. It reads the `IdentityDoc` first ([`super::doc`]), then
//! sends the list to the join or the stale step ([`super::route`]), and only then
//! decides, by where the records came from ([`Source`]), what a list that
//! teaches nothing means. A refused `IdentityDoc` of a held contact also goes to
//! the mark of an identity change ([`super::conflict`]), and what it proved
//! leaves with the decision on every exit ([`Accepted`]).

use pigeon_crypto::{
    account::AccountId, error::RecordError,
    identity_records::device_list::reload::StoredRevocations,
};

use super::{
    StoredContact,
    conflict::{self, IdentityChange, KnownTrust},
    doc::{AcceptedDoc, route_doc},
    route::{AcceptedList, Routed, route_list},
};
use crate::error::{RecordCause, SdkError};

/// Where the records an acceptance decides on come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// Served by a node to a caller that only asks to store them
    /// (`Profile::accept_contact`): a record older than the held one is refused
    /// (ADR 0014 section 2.9), unless it teaches a revocation, and so is another
    /// list for the held version that teaches nothing.
    Served,
    /// Served by a node to a send that has the contact in hand: a list that
    /// teaches nothing is not an error, the send goes on from the held list (ADR
    /// 0011 section 2.6, R4). What a list teaches is stored before anything else
    /// is asked of the node. An `IdentityDoc` older than the held one is no error
    /// either: the nodes of a private network hold the document their owner
    /// brought in, which can be behind the one this device knows. It is still
    /// verified, both signatures and the pinned key, before the held one stands
    /// in for it. Another document for the held version is refused.
    Resolved,
    /// Attached by the sender to its first message (ADR 0011 section 2.6, "The
    /// first-message frame"). The sender's view can be older than the
    /// contact's, because another device of the account may have published
    /// since, so a record older than the held one is not a refusal: the held
    /// record stays, and what an older list revokes is learned as before. An
    /// older `IdentityDoc` is still verified, both signatures, before the held
    /// one stands in for it. A newer record is joined; a fork that teaches
    /// nothing refuses the message.
    Attached,
}

/// What an acceptance decided: the contact the records make, and what a caller
/// must do with it.
pub(crate) struct Acceptance {
    /// The contact to store: the held one with what the records changed.
    pub(crate) contact: StoredContact,
    /// Whether `contact` differs from the held one. A caller stores it only when
    /// it does: an answer that teaches nothing writes nothing.
    pub(crate) changed: bool,
    /// Whether the stale step taught a revocation: a caller that refuses the
    /// whole message later still stores `contact`, because a revocation a node
    /// may never serve again must not be lost with the message.
    pub(crate) learned: bool,
    /// Set when `contact` is to be stored and the call still refused: another
    /// list for the held version taught a revocation
    /// ([`SdkError::PeerEquivocation`]), or the `IdentityDoc` was refused while
    /// the `DeviceList` of the same answer taught. The caller stores `contact`
    /// and then reports this error.
    pub(crate) refusal: Option<SdkError>,
}

impl Acceptance {
    /// This acceptance with the revoked keys `deleted` of a deleted contact applied to its
    /// contact (`StoredContact::with_deleted_revocations`).
    ///
    /// # Errors
    ///
    /// As `StoredContact::with_deleted_revocations`.
    pub(crate) fn with_deleted_revocations(
        self,
        deleted: &StoredRevocations,
    ) -> Result<Self, SdkError> {
        Ok(Self {
            contact: self.contact.with_deleted_revocations(deleted)?,
            ..self
        })
    }
}

/// The decision of [`accept_from`] and the identity change the refused
/// `IdentityDoc` proved, if any. The change is set whatever the decision is, an
/// error included: a record that proves a change usually comes with a list only
/// the conflicting keys verify, so the decision is a refusal. A caller writes the mark before it
/// acts on the result.
#[must_use = "a proven identity change that is dropped marks nothing"]
pub(crate) struct Accepted {
    /// What the records make of the contact, or why they are refused.
    pub(crate) result: Result<Acceptance, SdkError>,
    /// The identity change to mark (`super::conflict`).
    pub(crate) change: Option<IdentityChange>,
}

/// What the routing of a list means for the contact.
enum Outcome {
    /// The held list stays as it is.
    Keep(AcceptedList),
    /// Another list: joined, or the held one with the tombstones the stale step
    /// taught.
    Replace {
        accepted: AcceptedList,
        learned: bool,
        refusal: Option<SdkError>,
    },
}

/// As [`accept_from`], for a `DeviceList` alone from a node: the `IdentityDoc` is
/// the one `held` already holds. The `DeviceList` fetch of rule R3 asks a node
/// for the list only.
///
/// The held document is not received, so it is never refused and nothing can
/// prove an identity change here.
///
/// # Errors
///
/// As [`accept_from`].
pub(crate) fn accept_served_list(
    held: &StoredContact,
    device_list_bytes: &[u8],
) -> Result<Acceptance, SdkError> {
    accept_routed(
        Source::Served,
        Some(held),
        held.account_id_crypto(),
        Ok(AcceptedDoc::held(held)),
        device_list_bytes,
    )
}

/// Decides whether the records of `source` are accepted for the contact `held`
/// (`None`: a first sight), and returns the contact they make.
///
/// A `DeviceList` older than the held one is not simply refused: when it is
/// signed by the account and revokes something the contact does not have
/// revoked, the contact learns that revocation. The contact keeps its newest
/// list and version. So does a **fork**, another list signed for the held
/// version (ADR 0011 section 2.6, merge list, point 6.1): the contact learns its
/// revocations, and the [`Acceptance`] says the call is still refused as an
/// equivocation, so the caller can store what was learned and report it. A list
/// that teaches nothing (an identical copy, a lower list, a fork) verifies no
/// signature and writes nothing.
///
/// With a held contact an `IdentityDoc` that is refused (older, forged, another
/// post-quantum key, an equivocation) does not stop the list of the answer: the
/// list is checked under the keys of the **held** document, stored, and the
/// error of the document is returned after it (`Acceptance::refusal`). A list
/// that fails to verify is the error of the call, whatever the document was.
///
/// Every refusal of the `IdentityDoc` of a held contact, whatever its variant,
/// is also handed to `conflict::decide` with `known`, the trust state read before
/// the call, and the change it proves is in [`Accepted::change`] on every exit.
///
/// # Errors
///
/// In [`Accepted::result`]: [`SdkError::PeerRecord`] when a record does not
/// verify (wrong account, bad signature, a pinned key that changed, or, for
/// [`Source::Served`], a version older than the held one for a record that
/// teaches nothing); [`SdkError::PeerEquivocation`] for another `IdentityDoc`
/// signed for the held version when the list changes nothing. Nothing is
/// stored for an error.
pub(crate) fn accept_from(
    source: Source,
    held: Option<&StoredContact>,
    known: KnownTrust<'_>,
    account_id: &AccountId,
    identity_doc_bytes: &[u8],
    device_list_bytes: &[u8],
) -> Accepted {
    let doc = route_doc(source, held, account_id, identity_doc_bytes);
    let change = match (&doc, held) {
        (Err(_), Some(held)) => conflict::decide(known, held, identity_doc_bytes),
        _ => None,
    };
    Accepted {
        result: accept_routed(source, held, account_id, doc, device_list_bytes),
        change,
    }
}

/// The decision of [`accept_from`] once the `IdentityDoc` was routed.
fn accept_routed(
    source: Source,
    held: Option<&StoredContact>,
    account_id: &AccountId,
    routed_doc: Result<AcceptedDoc, SdkError>,
    device_list_bytes: &[u8],
) -> Result<Acceptance, SdkError> {
    let (doc, doc_refusal) = match (routed_doc, held) {
        (Ok(doc), _) => (doc, None),
        (Err(refused), Some(held)) => (AcceptedDoc::held(held), Some(refused)),
        (Err(refused), None) => return Err(refused),
    };
    // The one step every received list goes through, under the keys of the
    // document that stands (the held one when the received one was refused).
    let routed = route_list(held, doc.doc.keys(), device_list_bytes)?;
    // A list that teaches nothing and is refused by `source` has no error of its
    // own worth more than a refused document: the document's error is returned.
    let outcome = match decide(source, routed) {
        Ok(outcome) => outcome,
        Err(refused) => return Err(doc_refusal.unwrap_or(refused)),
    };
    let (list, list_changed, learned, list_refusal) = match outcome {
        Outcome::Keep(kept) => (kept, false, false, None),
        Outcome::Replace {
            accepted,
            learned,
            refusal,
        } => (accepted, true, learned, refusal),
    };
    let changed = list_changed || doc.replaces_held;
    let refusal = doc_refusal.or(list_refusal);
    if !changed && let Some(refused) = refusal {
        return Err(refused);
    }
    let contact = StoredContact {
        account_id: *account_id,
        identity_pq: doc.doc.keys().identity_pq_public_key().clone(),
        identity_doc: doc.doc,
        identity_doc_bytes: doc.bytes,
        device_list: list.list,
        device_list_bytes: list.bytes,
        // The label of a held contact outlives every record accepted for it.
        username: held.and_then(|held| held.username_crypto().cloned()),
    };
    Ok(Acceptance {
        contact,
        changed,
        learned,
        refusal,
    })
}

/// What the routing of a list means for a caller of `source`.
fn decide(source: Source, routed: Routed) -> Result<Outcome, SdkError> {
    match routed {
        Routed::Joined(accepted) => Ok(Outcome::Replace {
            accepted,
            learned: false,
            refusal: None,
        }),
        Routed::Learned { accepted, fork } => Ok(Outcome::Replace {
            accepted,
            learned: true,
            refusal: fork.then_some(SdkError::PeerEquivocation {
                kind: crate::identifiers::RecordKind::DeviceList,
            }),
        }),
        Routed::NothingNew { kept, stale: None } => Ok(Outcome::Keep(kept)),
        Routed::NothingNew {
            kept,
            stale: Some((received, known)),
        } => match source {
            Source::Resolved => Ok(Outcome::Keep(kept)),
            Source::Attached if received < known => Ok(Outcome::Keep(kept)),
            Source::Served | Source::Attached => {
                Err(SdkError::PeerRecord(RecordCause(RecordError::NotNewer {
                    received,
                    known,
                })))
            }
        },
    }
}
