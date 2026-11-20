// SPDX-License-Identifier: AGPL-3.0-only
//! Step 6 of the decrypt-then-bind list (spec section 3.11.3; ADR 0011 section
//! 2.6): the one transaction that stores a bound first message, for a contact
//! and for a sibling device of the own account alike. The module documentation
//! of [`super`] gives the order and the reasons.
//!
//! [`ProfileInbox::commit_first_message`] is the one place that spends the
//! one-time prekey of a first message: it reads the prekey record again with
//! its exact sealed bytes, removes the id from that copy, and replaces the
//! record in the same transaction as the session record and the base key of
//! the state the message started. What differs between the two paths is the
//! guard that opens the transaction, a [`CommitScope`]: a contact swaps the
//! contact the records make, a sibling asks for its holder again.

use pigeon_core::inbox::{BoundMessage, Inbox, OpenOutcome};
use pigeon_crypto::session::seen_base_key::SeenBaseKey;
use pigeon_crypto::{account::AccountId, identity_records::device_list::RemoteDevice};
use pigeon_store::{
    database::Transaction,
    error::{SessionError, StoreError},
    private_prekeys, seen_base_keys,
    sessions::SessionRows,
};

use super::{Failure, ProfileInbox, ReceiveError, before_contact_store, before_swap, contention};
use crate::{
    contacts::StoredContact,
    profile::{directory::stored_contacts::ReadContact, sessions::session_commit_error},
};

/// What the transaction of step 6 also guards, besides the session, the base
/// key and the prekey record.
pub(super) enum CommitScope<'a> {
    /// A message of a contact: the contact the attached records make is stored
    /// with a compare-and-swap of the record `read` came from.
    Contact {
        /// The account the message names.
        account_id: &'a AccountId,
        /// The contact row as it was read at the start of the open.
        read: Option<&'a ReadContact>,
        /// The contact the acceptance made.
        contact: &'a StoredContact,
    },
    /// A message of a sibling device: no contact is stored, and `holder` must
    /// still be the holder of its id in the own lists when the transaction
    /// runs.
    Own {
        /// The device the message was bound to.
        holder: &'a RemoteDevice,
    },
}

impl CommitScope<'_> {
    /// Runs just before the transaction of a contact's message; a gap tests
    /// use to make another handle write the contact. Nothing for a sibling.
    fn before_store(&self) {
        match self {
            Self::Contact { .. } => before_contact_store(),
            Self::Own { .. } => {}
        }
    }
}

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
fn store_fresh_state(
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
    /// Step 6: in one database transaction, runs the guard of `scope`, writes
    /// the session record of the bound message with its provenance byte, stores
    /// the base key of the state it started and replaces the stored prekey
    /// record by the set without the spent one-time prekey; then removes that
    /// prekey from the held set of the inbox. Either all of them are stored or
    /// none is (a lost compare-and-swap in one, or a base key already stored,
    /// rolls the others back). The plaintext is handed out only after this
    /// returns.
    ///
    /// A message that spent no one-time prekey leaves the inbox intact on a
    /// failure; one that did leaves it stale, because its held set may no
    /// longer agree with the store.
    pub(super) fn commit_first_message(
        &self,
        inbox: &mut Inbox,
        scope: &CommitScope<'_>,
        bound: BoundMessage,
    ) -> Result<OpenOutcome, Failure> {
        before_commit(bound.fresh_state().as_ref());
        let Some(id) = bound.spent_one_time_prekey() else {
            scope.before_store();
            return self
                .store_bound(scope, bound, |_| Ok(()))
                .map_err(Failure::InboxIntact);
        };
        // The held set of this inbox may have gone stale (another handle spent
        // the prekey): the open is refused and the inbox is rebuilt.
        if !inbox.held_prekeys().one_time_prekey_ids().contains(&id) {
            return Err(Failure::InboxStale(ReceiveError::PrekeyAlreadySpent));
        }
        let outcome = self
            .store_spending_prekey(scope, id, bound)
            .map_err(Failure::InboxStale)?;
        inbox.remove_spent_one_time_prekey(id);
        Ok(outcome)
    }

    /// [`ProfileInbox::store_bound`] with the prekey record read again with its
    /// exact sealed bytes and changed here, so the set written is the set of
    /// the bytes it is compared with: never a copy that went stale in the
    /// inbox.
    fn store_spending_prekey(
        &self,
        scope: &CommitScope<'_>,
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
        scope.before_store();
        before_swap();
        self.store_bound(scope, bound, |writes| {
            private_prekeys::replace_in(
                writes,
                &profile.root_key,
                registration_id,
                device_id,
                &held.sealed,
                &held.prekeys,
            )
        })
    }

    /// The transaction of step 6: the guard of `scope` runs, the base key is
    /// stored, the session record is written, then `also` runs. Any failure
    /// rolls all of it back; a lost compare-and-swap is
    /// [`ReceiveError::Contended`].
    fn store_bound(
        &self,
        scope: &CommitScope<'_>,
        bound: BoundMessage,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<OpenOutcome, ReceiveError> {
        let fresh_state = bound.fresh_state();
        let mut outcome = None;
        self.transact_in_scope(scope, |writes| {
            store_fresh_state(writes, fresh_state.as_ref())?;
            outcome = Some(
                bound
                    .commit(&mut SessionRows::new(writes))
                    .map_err(session_commit_error)?,
            );
            also(writes)
        })?;
        outcome.ok_or(ReceiveError::Contended)
    }

    /// Runs `writes` in one transaction behind the guard of `scope`.
    fn transact_in_scope(
        &self,
        scope: &CommitScope<'_>,
        writes: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<(), ReceiveError> {
        match scope {
            CommitScope::Contact {
                account_id,
                read,
                contact,
            } => self
                .profile
                .store_contact_with(account_id, *read, contact, writes)
                .map(drop)
                .map_err(contention),
            CommitScope::Own { holder } => self
                .profile
                .transact_with::<_, ReceiveError>(|transaction| {
                    self.ensure_own_holder(holder)?;
                    Ok(writes(transaction)?)
                })
                .map_err(contention),
        }
    }
}
