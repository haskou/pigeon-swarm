// SPDX-License-Identifier: AGPL-3.0-only
//! Step 6 of the decrypt-then-bind order: the one transaction that stores a
//! bound first message (ADR 0011 section 2.6; PS-482, PS-484). The module
//! documentation of [`super`] gives the order and the reasons.

use pigeon_core::inbox::{BoundMessage, Inbox, OpenOutcome};
use pigeon_crypto::account::AccountId;
use pigeon_store::{private_prekeys, sessions::SessionRows};

use super::{Failure, ProfileInbox, ReceiveError, before_contact_store, before_swap, contention};
use crate::{
    contacts::{Acceptance, StoredContact},
    profile::{sessions::session_commit_error, stored_contacts::ReadContact},
};

impl ProfileInbox<'_> {
    /// Stores what the attached records of a **refused** message taught, so a
    /// revocation that only this message carried is not lost with it (ADR 0011
    /// section 2.6, merge list, point 6.1): the contact the acceptance made is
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
    /// The contention of a lost compare-and-swap (the caller reads again), or the
    /// store error of the write.
    pub(super) fn keep_what_was_learned(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        acceptance: &Acceptance,
    ) -> Result<(), Failure> {
        if !acceptance.learned {
            return Ok(());
        }
        self.profile
            .store_contact(account_id, read, &acceptance.contact)
            .map_err(|error| Failure::InboxIntact(contention(error)))
    }

    /// Step 6: in one database transaction, stores the contact the records make,
    /// writes the session record of the bound message with its provenance byte
    /// and replaces the stored prekey record by the set without the spent
    /// one-time prekey; then removes that prekey from the held set of the
    /// inbox. Either all of them are stored or none is (a lost
    /// compare-and-swap in one rolls the others back). The plaintext is handed
    /// out only after this returns.
    pub(super) fn commit(
        &self,
        inbox: &mut Inbox,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        bound: BoundMessage,
    ) -> Result<OpenOutcome, Failure> {
        let Some(id) = bound.spent_one_time_prekey() else {
            before_contact_store();
            let mut outcome = None;
            self.profile
                .store_contact_with(account_id, read, contact, |writes| {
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
        let mut outcome = None;
        profile
            .store_contact_with(account_id, read, contact, |writes| {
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
