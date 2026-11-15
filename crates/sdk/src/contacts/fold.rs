// SPDX-License-Identifier: AGPL-3.0-only
//! Every answer of one fetch, decided one after the other against the contact
//! the earlier ones made (ADR 0011 section 2.6, merge list, point 6.1: a fetch
//! that asks several nodes passes **every** answer on, the lower ones included;
//! keeping only the highest would drop the revocation, the client form of ADR
//! 0014 O7).
//!
//! The answers are folded in ascending order of the version of their list, and
//! answers at one version in ascending order of their bytes (the list, then the
//! `IdentityDoc`). A fork of the held version is therefore decided against the
//! version it forks, and two lists at one newer version are joined in an order
//! that does not depend on which node answered first: the revoked set, the
//! result and the stored bytes depend on the set of answers, not on its order.
//! An empty set of answers is a fetch that got no answer (rule R3, "no answer"):
//! it is [`TransportError::TimedOut`], although no request ran here. An answer
//! that is refused does not stop the ones after it. The result is:
//!
//! - a report (an equivocation, or a refused `IdentityDoc` beside a list that
//!   taught) when any answer asked for one, the first in fold order, after the
//!   contact is stored;
//! - else the contact, when any answer was accepted;
//! - else the first refusal.
//!
//! Beside the result, the first identity change an answer proved
//! ([`super::conflict`]), whatever the result is. Once one answer proved a
//! change, the later ones are decided as for a contact already marked, so one
//! fold proves at most once, however many answers carry a conflicting record.

use pigeon_crypto::account::AccountId;
use pigeon_proto::identity_records::{DeviceList, Signed};

use super::{
    StoredContact,
    accept::{Source, accept_from},
    conflict::{IdentityChange, KnownTrust},
};
use crate::error::{SdkError, TransportError};

/// What folding the answers did to the contact.
pub(crate) enum Folded {
    /// Every answer was accepted and none changed the contact: nothing is
    /// written.
    Unchanged,
    /// The contact the answers make, to be stored in one transaction, and the
    /// error to return once it is stored (if an answer asked for one).
    Changed {
        /// The contact to store.
        contact: Box<StoredContact>,
        /// The report to return after the store.
        refusal: Option<SdkError>,
    },
}

/// The result of [`fold_answers`] and the identity change an answer proved, if
/// any; the change is set on every exit, a refusal included.
#[must_use = "a proven identity change that is dropped marks nothing"]
pub(crate) struct FoldOutcome {
    /// What folding the answers did to the contact, or the refusal.
    pub(crate) result: Result<Folded, SdkError>,
    /// The identity change to mark.
    pub(crate) change: Option<IdentityChange>,
}

/// The version a served list carries, `0` when it does not decode (the
/// acceptance refuses such an answer, wherever it sorts).
fn version_of(device_list: &[u8]) -> u64 {
    Signed::<DeviceList>::decode(device_list).map_or(0, |signed| signed.fields.version)
}

/// Folds `answers`, each an `IdentityDoc` and a `DeviceList` as one node served
/// them, for the contact `held` (`None`: a first sight) whose trust state was
/// `known` before the fold.
///
/// # Errors
///
/// In [`FoldOutcome::result`]: [`SdkError::Transport`] (`TimedOut`) when there
/// is no answer at all; the first refusal when no answer was accepted; see
/// [`accept_from`].
pub(crate) fn fold_answers(
    source: Source,
    held: Option<&StoredContact>,
    known: KnownTrust<'_>,
    account_id: &AccountId,
    answers: &[(&[u8], &[u8])],
) -> FoldOutcome {
    let mut ascending: Vec<&(&[u8], &[u8])> = answers.iter().collect();
    ascending.sort_by(|(first_doc, first_list), (second_doc, second_list)| {
        (version_of(first_list), first_list, first_doc).cmp(&(
            version_of(second_list),
            second_list,
            second_doc,
        ))
    });
    let mut working: Option<StoredContact> = None;
    let mut report: Option<SdkError> = None;
    let mut first_refusal: Option<SdkError> = None;
    let mut accepted_any = false;
    let mut change: Option<IdentityChange> = None;
    for (identity_doc, device_list) in ascending {
        let basis = working.as_ref().or(held);
        let known_now = if change.is_some() {
            known.marked()
        } else {
            known
        };
        let accepted = accept_from(
            source,
            basis,
            known_now,
            account_id,
            identity_doc,
            device_list,
        );
        change = change.or(accepted.change);
        match accepted.result {
            Ok(acceptance) => {
                accepted_any = true;
                if acceptance.changed {
                    working = Some(acceptance.contact);
                }
                if report.is_none() {
                    report = acceptance.refusal;
                }
            }
            Err(refused) => {
                first_refusal.get_or_insert(refused);
            }
        }
    }
    let result = match (working, report, accepted_any) {
        (Some(contact), refusal, _) => Ok(Folded::Changed {
            contact: Box::new(contact),
            refusal,
        }),
        (None, _, true) => Ok(Folded::Unchanged),
        (None, _, false) => Err(first_refusal.unwrap_or(TransportError::TimedOut.into())),
    };
    FoldOutcome { result, change }
}
