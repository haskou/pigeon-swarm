// SPDX-License-Identifier: AGPL-3.0-only
//! Step 6 of the decrypt-then-bind order: the one transaction that stores a
//! bound first message (ADR 0011 section 2.6; PS-482, PS-484). The module
//! documentation of [`super`] gives the order and the reasons.
//!
//! The acceptance of the attached records is here too, with the mark of an
//! identity change they prove (spec section 3.2, `profile/directory/trust.rs`): a refused
//! acceptance marks before the refusal returns, and a keep of what a refused
//! message taught stores the mark in its own transaction.

use pigeon_core::inbox::{BoundMessage, Inbox, OpenOutcome, PendingFirstMessage};
use pigeon_crypto::{account::AccountId, session::seen_base_key::SeenBaseKey};
use pigeon_store::{
    correspondents::trust::TrustRecord,
    database::Transaction,
    error::{SessionError, StoreError},
    private_prekeys, seen_base_keys,
    sessions::SessionRows,
};

use super::{
    Failure, OPEN_ATTEMPTS, ProfileInbox, ReceiveError, before_contact_store, before_swap,
    contention,
};
use crate::{
    contacts::{Acceptance, IdentityChange, KnownTrust, Source, StoredContact, accept_from},
    error::SdkError,
    profile::{
        directory::{stored_contacts::ReadContact, trust::mark_identity_change_in},
        sessions::session_commit_error,
    },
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

/// Runs between the bind and the commit with the base key the commit will
/// store, so a test can make another handle store it in that gap. Nothing in
/// a release build.
#[cfg(test)]
pub(super) fn before_commit(fresh_state: Option<&SeenBaseKey>) {
    super::tests::run_before_commit_hook(fresh_state);
}

/// Nothing happens between the bind and the commit outside tests.
#[cfg(not(test))]
pub(super) const fn before_commit(_fresh_state: Option<&SeenBaseKey>) {}

/// Stores the base key of the state the bound message started, in the
/// transaction of step 6, so that a replay of the message is refused at its
/// open from then on (ADR 0011 section 2.6, "Replay and delivery order"). A
/// message that continued a held state started none and stores nothing.
///
/// # Errors
/// [`SessionError::SeenBaseKeyStored`] when the key is already stored: another
/// handle accepted the same message since it was opened, and the error rolls
/// the whole transaction back (no session, contact or prekey change, no
/// plaintext). The store error of the insert.
pub(super) fn store_fresh_state(
    writes: &Transaction<'_>,
    fresh_state: Option<&SeenBaseKey>,
) -> Result<(), StoreError> {
    let Some(base_key) = fresh_state else {
        return Ok(());
    };
    if seen_base_keys::insert_in(writes, base_key)? {
        Ok(())
    } else {
        Err(StoreError::Session(SessionError::SeenBaseKeyStored))
    }
}

impl ProfileInbox<'_> {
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
    /// [`ProfileInbox::commit`], and when the commit refuses the message, for
    /// any reason (a one-time prekey that another handle already spent, a store
    /// error, a swap lost to another handle),
    /// [`ProfileInbox::keep_what_was_learned`] stores the revocation the stale
    /// step learned, so it is not lost with the message (ADR 0011 section 2.6,
    /// step 6; merge list, point 6.8). The keep also runs when the commit lost
    /// a swap: the retry of the round starts from the records that won, and when
    /// another blob spent the same one-time prekey it fails in libsignal before
    /// anything is learned again.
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
        let contact = &acceptance.acceptance.contact;
        let refused = match self.commit(inbox, account_id, read, contact, bound) {
            Ok(outcome) => return Ok(outcome),
            Err(refused) => refused,
        };
        // The variant of the commit failure decides what happens to the inbox,
        // so it is the one returned whatever the keep does (R6).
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

    /// Step 6: in one database transaction, stores the contact the records make,
    /// writes the session record of the bound message with its provenance byte,
    /// stores the base key of the state it started and replaces the stored
    /// prekey record by the set without the spent one-time prekey; then removes
    /// that prekey from the held set of the inbox. Either all of them are
    /// stored or none is (a lost compare-and-swap in one, or a base key already
    /// stored, rolls the others back). The plaintext is handed out only after
    /// this returns.
    pub(super) fn commit(
        &self,
        inbox: &mut Inbox,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        bound: BoundMessage,
    ) -> Result<OpenOutcome, Failure> {
        before_commit(bound.fresh_state().as_ref());
        let Some(id) = bound.spent_one_time_prekey() else {
            before_contact_store();
            let fresh_state = bound.fresh_state();
            let mut outcome = None;
            self.profile
                .store_contact_with(account_id, read, contact, |writes| {
                    store_fresh_state(writes, fresh_state.as_ref())?;
                    outcome = Some(
                        bound
                            .commit(&mut SessionRows::new(writes))
                            .map_err(session_commit_error)?,
                    );
                    Ok(())
                })
                .map_err(|error| Failure::InboxIntact(contention(error)))?;
            return outcome.ok_or(Failure::InboxIntact(ReceiveError::Contended));
        };
        // The held set of this inbox may have gone stale (another handle spent
        // the prekey): the open is refused and the inbox is rebuilt.
        if !inbox.held_prekeys().one_time_prekey_ids().contains(&id) {
            return Err(Failure::InboxStale(ReceiveError::PrekeyAlreadySpent));
        }
        let outcome = self
            .store_with_spent_prekey(account_id, read, contact, id, bound)
            .map_err(Failure::InboxStale)?;
        inbox.remove_spent_one_time_prekey(id);
        Ok(outcome)
    }

    /// The transaction of step 6: the contact, the session record and the prekey
    /// record, read again with its exact sealed bytes and changed here, so the
    /// set written is the set of the bytes it is compared with: never a copy
    /// that went stale in the inbox.
    fn store_with_spent_prekey(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        id: u32,
        bound: BoundMessage,
    ) -> Result<OpenOutcome, ReceiveError> {
        let profile = self.profile;
        let registration_id = profile.device.registration_id();
        let device_id = profile.device_id;
        let mut held = private_prekeys::load_with_seal(
            &profile.database,
            &profile.root_key,
            registration_id,
            device_id,
        )?
        .ok_or(ReceiveError::NoHeldPrekeys)?;
        if !held.prekeys.remove_one_time_prekey(id) {
            return Err(ReceiveError::PrekeyAlreadySpent);
        }
        before_contact_store();
        before_swap();
        let fresh_state = bound.fresh_state();
        let mut outcome = None;
        profile
            .store_contact_with(account_id, read, contact, |writes| {
                store_fresh_state(writes, fresh_state.as_ref())?;
                outcome = Some(
                    bound
                        .commit(&mut SessionRows::new(writes))
                        .map_err(session_commit_error)?,
                );
                private_prekeys::replace_in(
                    writes,
                    &profile.root_key,
                    registration_id,
                    device_id,
                    &held.sealed,
                    &held.prekeys,
                )
            })
            .map_err(contention)?;
        outcome.ok_or(ReceiveError::Contended)
    }
}
