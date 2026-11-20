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
    error::CoreError,
    inbox::{BoundMessage, ClaimedSender, Inbox, OpenOutcome, PendingFirstMessage},
};
use pigeon_crypto::{
    account::AccountId, identity_records::device_list::RemoteDevice, session::peer::SessionPeer,
};
use pigeon_store::correspondents::trust::TrustRecord;

use super::{Failure, OPEN_ATTEMPTS, ProfileInbox, ReceiveError, contention, store::CommitScope};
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
    trust: Option<TrustRecord>,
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
    /// holder of the claimed device id in the contact they make.
    ///
    /// Whatever refuses the message, the revocations the attached list taught
    /// are stored first: an older list or a fork may never be served again, and
    /// the message was the only carrier (ADR 0011 section 2.6, merge list,
    /// point 6.1). The refusal is the one of the acceptance (a fork that
    /// taught, a refused `IdentityDoc`), the lack of a holder, or the bind; any
    /// refusal at the commit is kept the same way by
    /// [`ProfileInbox::commit_keeping_what_was_learned`].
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
            .device_list()
            .active_device(claimed.device_id)
            .ok_or(ReceiveError::NoActiveHolder);
        let bound = match (refusal, remote) {
            (Some(refusal), _) => Err(refusal),
            (None, Err(no_holder)) => Err(no_holder),
            (None, Ok(remote)) => SessionPeer::new(contact.identity_doc().keys(), &remote)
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
        let trust = self.profile.trust_before_acceptance(account_id, held)?;
        let known = KnownTrust::of(trust.as_ref());
        let accepted = accept_from(
            Source::Attached,
            held,
            known,
            account_id,
            identity_doc,
            device_list,
        );
        match accepted.result {
            Ok(acceptance) => Ok(Ok(AttachedAcceptance {
                acceptance,
                change: accepted.change,
                trust,
            })),
            Err(refused) => {
                self.profile
                    .mark_identity_change(account_id, trust.as_ref(), accepted.change.as_ref())
                    .map_err(|error| Failure::InboxIntact(contention(error)))?;
                Ok(Err(refused))
            }
        }
    }

    /// Stores what the attached records of a **refused** message taught (it
    /// does not bind, or its commit is refused), so a revocation that only this
    /// message carried is not lost with it (ADR 0011 section 2.6, merge list,
    /// points 6.1 and 6.8): the contact the acceptance made is
    /// written against the record it was read from, in a transaction of its own
    /// that spends no prekey and writes no session. Nothing is written when the
    /// stale step taught nothing; a newer list that the message would have
    /// joined is not kept, as before.
    ///
    /// The contact written is the one the acceptance made, so it also carries a
    /// newer attached `IdentityDoc` that verified under the pinned
    /// post-quantum key (a refusal such as a failed binding does not undo
    /// that). That document is signed by the account and pinned, so keeping it
    /// teaches nothing a node could not serve, and it replaces the held one
    /// only by a higher version (ADR 0014 section 2.9). The held document is not
    /// stored instead because the learned list was verified under the keys of
    /// the document that stood for it.
    ///
    /// # Errors
    /// The contention of a lost compare-and-swap, or the store error of the
    /// write. After a refusal before the commit the caller reads again on
    /// contention; after a refused commit
    /// ([`ProfileInbox::commit_keeping_what_was_learned`]) the caller re-reads
    /// the contact itself and accepts the attached records again.
    ///
    /// The identity change the records proved is marked in the same
    /// transaction as the contact, or alone when nothing was learned.
    pub(super) fn keep_what_was_learned(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        attached: &AttachedAcceptance,
    ) -> Result<(), Failure> {
        let (trust, change) = (attached.trust.as_ref(), attached.change.as_ref());
        if !attached.acceptance.learned {
            return self
                .profile
                .mark_identity_change(account_id, trust, change)
                .map_err(|error| Failure::InboxIntact(contention(error)));
        }
        before_keep();
        self.profile
            .store_contact_with(account_id, read, &attached.acceptance.contact, |writes| {
                mark_identity_change_in(writes, account_id, trust, change)
            })
            .map(drop)
            .map_err(|error| Failure::InboxIntact(contention(error)))
    }

    /// Step 6 for a bound message whose records may have taught a revocation:
    /// [`ProfileInbox::commit_first_message`], and when the commit refuses the
    /// message, for any reason (a one-time prekey that another handle already
    /// spent, a store error, a swap lost to another handle),
    /// [`ProfileInbox::keep_what_was_learned`] stores the revocation the stale
    /// step learned, so it is not lost with the message (ADR 0011 section 2.6,
    /// step 6 of spec section 3.11.3; merge list, point 6.8). The keep also
    /// runs when the commit lost a swap: the retry of the round starts from the
    /// records that won, and when another blob spent the same one-time prekey
    /// it fails in libsignal before anything is learned again.
    ///
    /// A keep that loses its own swap reads the contact again and accepts the
    /// attached records again (`attached`), at most [`OPEN_ATTEMPTS`] keeps in
    /// all; a revocation another handle stored meanwhile makes the next
    /// acceptance learn nothing, and that ends it.
    ///
    /// # Errors
    /// The failure of the commit, with its variant: the inbox is rebuilt after
    /// a refusal that left its held set stale, whatever the keep returned. Only
    /// an error of the keep other than a lost swap replaces the error of the
    /// commit, inside that variant; a keep whose swap is lost on every attempt
    /// stores nothing and leaves the commit error as it is.
    pub(super) fn commit_keeping_what_was_learned(
        &self,
        inbox: &mut Inbox,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        acceptance: &AttachedAcceptance,
        attached: Option<&AttachedRecords>,
        bound: BoundMessage,
    ) -> Result<OpenOutcome, Failure> {
        let scope = CommitScope::Contact {
            account_id,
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
        };
        match self.keep_after_refused_commit(account_id, read, acceptance, attached) {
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
        for _ in 1..OPEN_ATTEMPTS {
            match self.keep_again(account_id, attached) {
                Err(ReceiveError::Contended) => {}
                kept => return kept,
            }
        }
        Err(ReceiveError::Contended)
    }

    /// One more keep, from the contact as it is now: another handle wrote it
    /// since it was read. The attached records are accepted against it again,
    /// so what is stored is the contact those records make now, and nothing is
    /// stored when they teach nothing any more (another handle stored the
    /// revocation) or no longer verify against the contact (nothing can be
    /// learned from them). An identity change they prove is still marked.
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
