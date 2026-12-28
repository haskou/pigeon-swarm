// SPDX-License-Identifier: AGPL-3.0-only
//! The attached records of a first message from a contact: their acceptance
//! (step 4 of the decrypt-then-bind list, spec section 3.11.3), the bind to the
//! holder they name (step 5), and the keep of what a refused message taught
//! (step 6, spec section 3.11.3; ADR 0011 section 2.6). The transaction that
//! stores a bound message, also step 6, is `store.rs`. The module documentation
//! of [`super`] gives the order and the reasons.
//!
//! The acceptance of the attached records carries the mark of an identity
//! change they prove (spec section 3.2, `profile/directory/trust.rs`): a
//! refused acceptance marks before the refusal returns, and a keep of what a
//! refused message taught stores the mark in its own transaction.

use pigeon_core::{
    contacts::trust::TrustRead,
    error::CoreError,
    inbox::{BoundMessage, ClaimedSender, Inbox, PendingFirstMessage},
};
use pigeon_crypto::{
    account::AccountId, identity_records::device_list::RemoteDevice, session::peer::SessionPeer,
};

use super::{
    Failure, ProfileInbox, ReceiveError, contention,
    store::{CommitScope, Committed},
};
use crate::profile::transaction::SWAP_ROUNDS;
use crate::{
    contacts::{Acceptance, IdentityChange, KnownTrust, Source, accept_from},
    error::SdkError,
    profile::directory::{stored_contacts::ReadContact, trust::mark_identity_change_in},
};

/// The attached records of a first message, accepted for the sender: the
/// decision of the contact rules, the identity change they proved and the trust
/// record it was decided on (the `expected` of the mark's compare-and-swap).
pub(super) struct AttachedAcceptance {
    /// What the records make of the contact.
    pub(super) acceptance: Acceptance,
    change: Option<IdentityChange>,
    trust: TrustRead,
}

/// The records a first message attached, kept as bytes past the bind (which
/// consumes the message) so a keep that lost its swap can accept them again.
/// Public records of the sender: no secret.
pub(super) struct AttachedRecords {
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
}

impl AttachedRecords {
    /// The records of `pending`, copied only when `acceptance` learned a
    /// revocation: nothing else is ever kept after a refusal.
    pub(super) fn when_learned(
        pending: &PendingFirstMessage<'_>,
        acceptance: &AttachedAcceptance,
    ) -> Option<Self> {
        acceptance.acceptance.learned.then(|| Self {
            identity_doc: pending.identity_doc().to_vec(),
            device_list: pending.device_list().to_vec(),
        })
    }
}

/// A first message of a contact, bound to the holder its attached records
/// name, with what the acceptance of those records decided.
pub(super) struct BoundAttached {
    /// The message, bound and not yet committed.
    pub(super) bound: BoundMessage,
    /// The device of the sender it was bound to.
    pub(super) sender: RemoteDevice,
    /// The acceptance of the attached records: the contact to store.
    pub(super) acceptance: AttachedAcceptance,
    /// The records, kept only when the acceptance learned a revocation.
    pub(super) records: Option<AttachedRecords>,
}

/// The error of a failure, whichever the state it leaves the inbox in.
fn failure_error(failure: Failure) -> ReceiveError {
    match failure {
        Failure::InboxIntact(error) | Failure::InboxStale(error) => error,
        Failure::AlreadyShown(_) => ReceiveError::AlreadyShown,
        Failure::Refused(refusal) => refusal.into(),
        Failure::ListDue(_) => ReceiveError::ContactListDue,
    }
}

/// Runs just before a keep stores the contact, so a test can make another
/// handle write the contact in that gap. Nothing in a release build.
#[cfg(test)]
fn before_keep() {
    super::tests::run_before_keep_hook();
}

/// Nothing happens before the keep outside tests.
#[cfg(not(test))]
const fn before_keep() {}

impl ProfileInbox<'_> {
    /// Accepts the records `pending` attached and binds the message to the
    /// holder of the claimed device id in the contact they make. Whatever
    /// refuses the message, the revocations the attached list taught are stored
    /// first: an older list or a fork may never be served again (ADR 0011
    /// section 2.6, merge list, point 6.1).
    pub(super) fn bind_attached(
        &self,
        pending: PendingFirstMessage<'_>,
        claimed: &ClaimedSender,
        read: Option<&ReadContact>,
    ) -> Result<BoundAttached, Failure> {
        let mut acceptance = self.accept_attached(&claimed.account_id, read, &pending)?;
        let records = AttachedRecords::when_learned(&pending, &acceptance);
        let refusal = acceptance.acceptance.refusal.take().map(ReceiveError::from);
        let contact = &acceptance.acceptance.contact;
        let remote = contact
            .holder_of(claimed.device_id)
            .ok_or(ReceiveError::NoActiveHolder);
        let bound = match (refusal, remote) {
            (Some(refusal), _) => Err(refusal),
            (None, Err(no_holder)) => Err(no_holder),
            (None, Ok(remote)) => SessionPeer::new(contact.identity_doc_crypto().keys(), &remote)
                .map_err(CoreError::from)
                .and_then(|peer| pending.bind(&peer))
                .map(|bound| (bound, remote))
                .map_err(ReceiveError::from),
        };
        match bound {
            Ok((bound, sender)) => Ok(BoundAttached {
                bound,
                sender,
                acceptance,
                records,
            }),
            Err(refusal) => {
                self.keep_what_was_learned(&claimed.account_id, read, &acceptance)?;
                Err(refusal.into())
            }
        }
    }

    /// Accepts the records `pending` attached for `account_id` against the
    /// contact `read` holds (`contacts::accept_from`, [`Source::Attached`]). An
    /// identity change they prove is marked before a refusal is returned.
    pub(super) fn accept_attached(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        pending: &PendingFirstMessage<'_>,
    ) -> Result<AttachedAcceptance, Failure> {
        self.decide_attached(
            account_id,
            read,
            pending.identity_doc(),
            pending.device_list(),
        )?
        .map_err(Failure::from)
    }

    /// The contact rules on attached records, with the trust record read first.
    /// The outer error is the read or the mark; the inner one is the refusal of
    /// the records, returned once the identity change they proved is marked.
    fn decide_attached(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<Result<AttachedAcceptance, SdkError>, Failure> {
        let held = read.map(|read| &read.contact);
        let deleted = self.profile.deleted_contact_revocations(account_id, read)?;
        let trust = self.profile.trust_before_acceptance(account_id, held)?;
        let known = KnownTrust::of(&trust);
        let accepted = accept_from(
            Source::Attached,
            held,
            known,
            account_id,
            identity_doc,
            device_list,
        );
        let decided = accepted.result.and_then(|acceptance| match &deleted {
            Some(deleted) => acceptance.with_deleted_revocations(deleted),
            None => Ok(acceptance),
        });
        match decided {
            Ok(acceptance) => Ok(Ok(AttachedAcceptance {
                acceptance,
                change: accepted.change,
                trust,
            })),
            Err(refused) => {
                self.profile
                    .mark_identity_change(&trust, accepted.change.as_ref())
                    .map_err(|error| Failure::InboxIntact(contention(error)))?;
                Ok(Err(refused))
            }
        }
    }

    /// Stores what the attached records of a **refused** message taught, so a
    /// revocation only this message carried is not lost (ADR 0011 section 2.6,
    /// merge list, points 6.1 and 6.8): the contact the acceptance made is
    /// written against the record it was read from, spending no prekey and
    /// writing no session; a proved identity change is marked in it.
    pub(super) fn keep_what_was_learned(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        attached: &AttachedAcceptance,
    ) -> Result<(), Failure> {
        let (trust, change) = (&attached.trust, attached.change.as_ref());
        if !attached.acceptance.learned {
            return self
                .profile
                .mark_identity_change(trust, change)
                .map_err(|error| Failure::InboxIntact(contention(error)));
        }
        before_keep();
        self.profile
            .store_contact_with(account_id, read, &attached.acceptance.contact, |writes| {
                mark_identity_change_in(writes, trust, change)
            })
            .map(drop)
            .map_err(|error| Failure::InboxIntact(contention(error)))
    }

    /// Step 6 for a bound message whose records may have taught a revocation:
    /// the commit, and when it refuses the message the keep of what the stale
    /// step learned (ADR 0011 section 2.6, point 6.8). A keep that loses its
    /// swap accepts the attached records again, at most [`SWAP_ROUNDS`]
    /// keeps; the inbox is rebuilt.
    pub(super) fn commit_keeping_what_was_learned(
        &self,
        inbox: &mut Inbox,
        sender: &RemoteDevice,
        read: Option<&ReadContact>,
        acceptance: &AttachedAcceptance,
        attached: Option<&AttachedRecords>,
        bound: BoundMessage,
    ) -> Result<Committed, Failure> {
        let scope = CommitScope::Contact {
            sender,
            read,
            contact: &acceptance.acceptance.contact,
        };
        let refused = match self.commit_first_message(inbox, &scope, bound) {
            Ok(outcome) => return Ok(outcome),
            Err(refused) => refused,
        };
        // The variant of the commit failure decides what happens to the inbox,
        // so it is the one returned whatever the keep does (spec section 3.11.3,
        // step 6: a refused message stores only what the stale step learned).
        let (variant, error): (fn(ReceiveError) -> Failure, ReceiveError) = match refused {
            Failure::InboxIntact(error) => (Failure::InboxIntact, error),
            Failure::InboxStale(error) => (Failure::InboxStale, error),
            shown @ (Failure::AlreadyShown(_) | Failure::Refused(_) | Failure::ListDue(_)) => {
                return Err(shown);
            }
        };
        match self.keep_after_refused_commit(sender.account_id(), read, acceptance, attached) {
            Err(kept) if !matches!(kept, ReceiveError::Contended) => Err(variant(kept)),
            _ => Err(variant(error)),
        }
    }

    /// The keep of [`ProfileInbox::commit_keeping_what_was_learned`], with its
    /// bounded re-acceptance. `Err(Contended)` means every attempt lost its
    /// swap.
    fn keep_after_refused_commit(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        acceptance: &AttachedAcceptance,
        attached: Option<&AttachedRecords>,
    ) -> Result<(), ReceiveError> {
        match self.keep_what_was_learned(account_id, read, acceptance) {
            Err(Failure::InboxIntact(ReceiveError::Contended)) => {}
            kept => return kept.map_err(failure_error),
        }
        let Some(attached) = attached else {
            return Err(ReceiveError::Contended);
        };
        for _ in 1..SWAP_ROUNDS {
            match self.keep_again(account_id, attached) {
                Err(ReceiveError::Contended) => {}
                kept => return kept,
            }
        }
        Err(ReceiveError::Contended)
    }

    /// One more keep, from the contact as it is now: another task wrote it
    /// since it was read. The attached records are accepted against it again;
    /// nothing is stored when they teach nothing any more or no longer verify
    /// against it. An identity change they prove is still marked.
    fn keep_again(
        &self,
        account_id: &AccountId,
        attached: &AttachedRecords,
    ) -> Result<(), ReceiveError> {
        let read = self.profile.read_contact(account_id)?;
        let decided = self
            .decide_attached(
                account_id,
                read.as_ref(),
                &attached.identity_doc,
                &attached.device_list,
            )
            .map_err(failure_error)?;
        let Ok(acceptance) = decided else {
            return Ok(());
        };
        self.keep_what_was_learned(account_id, read.as_ref(), &acceptance)
            .map_err(failure_error)
    }
}
