// SPDX-License-Identifier: AGPL-3.0-only
//! Step 6 of the decrypt-then-bind list (spec section 3.11.3; ADR 0011 section 2.6): the one
//! transaction that stores a bound first message, for a contact and for a sibling device of the
//! own account alike. The module documentation of [`super`] gives the order and the reasons.
//!
//! [`ProfileInbox::commit_first_message`] is the one place that spends the one-time prekey of a
//! first message: it reads the prekey record again with its exact sealed bytes, removes the id
//! from that copy, and replaces the record in the same transaction as the session record and the
//! base key of the state the message started. What differs between the two paths is the guard
//! that opens the transaction, a [`CommitScope`]: a contact swaps the contact the records make,
//! a sibling asks for its holder again.
//!
//! Every fresh state of either scope is listed under its sender account in that transaction, by
//! the room rule of the list of seen base keys (`store/base_keys.rs`). The commit of a contact
//! that is no correspondent also keeps the message-request bounds of its account there
//! (`store/requests.rs`). A contact's message also gets the verdict of the seen ids of its
//! account on its id and sender time, inside that transaction (`seen_verdict.rs`; ADR 0021
//! section 2.6.2, "Seen message ids (receiver)"). A hit or a refusal commits the transaction
//! whole (the contact, the spent prekey, the base key and the session are stored) and is
//! reported in [`Committed`]; nothing is shown or recorded for it. The one exception is the first
//! sight of a message request: a text already shown, a text whose time is refused, or a message
//! with no text, rolls the whole commit back and builds no request (`store/requests.rs`, ADR 0021
//! section 2.7). A new text of an account that is no correspondent is kept with its request here
//! (`store/request_text.rs`). A stored record that does not read back rolls the transaction back.
//! A message of a sibling records no id.
//!
//! A contact's message that starts a state also makes every text for its device that waits for a
//! first new seal due, in the same transaction: the device may have lost the session the texts were
//! sealed on (ADR 0021 section 2.6.2, "Re-seal"). A message on a known state changes no such text.

use pigeon_core::inbox::{BoundMessage, Inbox, OpenOutcome};
use pigeon_core::time::seconds_of;
use pigeon_crypto::session::{record::SessionRecordAddress, seen_base_key::SeenBaseKey};
use pigeon_crypto::{account::AccountId, identity_records::device_list::RemoteDevice};
use pigeon_store::{
    database::Transaction, error::StoreError, outbox::make_due_in, sessions::SessionRows,
};

mod base_keys;
mod request_text;
mod requests;

#[cfg(test)]
pub(super) use self::base_keys::base_key_cap;
use self::base_keys::list_fresh_state_in;

pub(super) use self::request_text::keep_request_text_in;
pub(super) use self::requests::check_established_request_in;
#[cfg(test)]
pub(super) use self::requests::request_cap;
use self::requests::{RequestCommit, RequestStanding, StepError, refuse_replayed_request};
use super::{Failure, ProfileInbox, ReceiveError, before_contact_store, before_swap, contention};
use crate::{
    contacts::StoredContact,
    error::SdkError,
    profile::{
        directory::stored_contacts::ReadContact,
        sessions::{
            seen_verdict::{SeenText, SeenVerdict, seen_verdict_in},
            session_commit_error,
        },
    },
};

/// What the transaction of step 6 also guards, besides the session, the base
/// key and the prekey record.
pub(super) enum CommitScope<'a> {
    /// A message of a contact: the contact the attached records make is stored
    /// with a compare-and-swap of the record `read` came from.
    Contact {
        /// The device the message was bound to.
        sender: &'a RemoteDevice,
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
    /// The account whose list of seen base keys the fresh state of the message joins: the sender
    /// of a contact's message, the own account for a sibling's.
    fn list_account(&self) -> &AccountId {
        match self {
            Self::Contact { sender, .. } => sender.account_id(),
            Self::Own { holder } => holder.account_id(),
        }
    }

    /// The device of a contact's message, whose account the seen ids are looked up
    /// in; none for a sibling's.
    const fn contact_sender(&self) -> Option<&RemoteDevice> {
        match self {
            Self::Contact { sender, .. } => Some(*sender),
            Self::Own { .. } => None,
        }
    }

    /// The account of [`CommitScope::contact_sender`].
    fn sender_account(&self) -> Option<&AccountId> {
        self.contact_sender().map(RemoteDevice::account_id)
    }

    /// Whether the profile held a contact row of the sender when the open started; never for a
    /// sibling, which has none.
    const fn contact_held(&self) -> bool {
        match self {
            Self::Contact { read, .. } => read.is_some(),
            Self::Own { .. } => false,
        }
    }

    /// Runs just before the transaction of a contact's message; a gap tests
    /// use to make another handle write the contact. Nothing for a sibling.
    fn before_store(&self) {
        match self {
            Self::Contact { .. } => before_contact_store(),
            Self::Own { .. } => {}
        }
    }
}

/// What the transaction of step 6 stored and found.
pub(super) struct Committed {
    /// The message as the commit opened it.
    pub(super) outcome: OpenOutcome,
    /// What the seen ids of the sender say of the id and the sender time of its
    /// text.
    pub(super) verdict: SeenVerdict,
    /// Whether the message brought a new text to a message request, which it may have made: the
    /// text was kept with the request or was over its bound, and is not handed out.
    pub(super) request: bool,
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

impl ProfileInbox<'_> {
    /// Step 6: in one database transaction, runs the guard of `scope`, writes
    /// the session record, stores the base key of the state it started and
    /// replaces the prekey record by the set without the spent one-time prekey,
    /// then removes it from the held set: all or none. A failure leaves the
    /// inbox intact, or stale when a one-time prekey was spent.
    pub(super) fn commit_first_message(
        &self,
        inbox: &mut Inbox,
        scope: &CommitScope<'_>,
        bound: BoundMessage,
    ) -> Result<Committed, Failure> {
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
    ) -> Result<Committed, ReceiveError> {
        let profile = self.profile;
        let registration_id = profile.signer.registration_id();
        let device_id = profile.device_id;
        let mut held = profile
            .vault
            .sealed_prekeys(&profile.database, registration_id, device_id)?
            .ok_or(ReceiveError::NoHeldPrekeys)?;
        if !held.prekeys.remove_one_time_prekey(id) {
            return Err(ReceiveError::PrekeyAlreadySpent);
        }
        scope.before_store();
        before_swap();
        self.store_bound(scope, bound, |writes| {
            profile.vault.replace_prekeys_in(
                writes,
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
    ) -> Result<Committed, ReceiveError> {
        let fresh_state = bound.fresh_state();
        // The clock is read before the transaction: a clock before 1970 keeps the blob and
        // writes nothing. A contact's message reads it always: the first-seen time of a
        // message request and the verdict of its text both come from it.
        let now_ms = scope
            .sender_account()
            .map(|_| self.profile.verdict_clock_ms())
            .transpose()?;
        let restarted = match (scope.contact_sender(), now_ms) {
            (Some(sender), Some(now_ms)) if fresh_state.is_some() => {
                let address = SessionRecordAddress::of(sender).map_err(SdkError::from)?;
                Some((address, seconds_of(now_ms)))
            }
            _ => None,
        };
        let mut committed = None;
        self.transact_in_scope(scope, |writes, tombstone_removed| {
            list_fresh_state_in(writes, scope.list_account(), fresh_state.as_ref())?;
            if let Some((address, now)) = &restarted {
                make_due_in(writes, address, None, *now)?;
            }
            let outcome = bound
                .commit(&mut SessionRows::new(writes))
                .map_err(session_commit_error)?;
            let standing = match (scope.sender_account(), now_ms) {
                (Some(account), Some(now_ms)) => Some(self.keep_request_in(
                    writes,
                    &RequestCommit {
                        account,
                        tombstone_removed,
                        contact_held: scope.contact_held(),
                        now: seconds_of(now_ms),
                    },
                )?),
                _ => None,
            };
            let verdict = match (
                scope.sender_account(),
                outcome.message_id(),
                outcome.sender_time_ms(),
                now_ms,
            ) {
                (Some(account), Some(id), Some(sender_time_ms), Some(now_ms)) => {
                    let text = SeenText {
                        account,
                        id,
                        sender_time_ms,
                        now_ms,
                    };
                    seen_verdict_in(writes, &text)?
                }
                _ => SeenVerdict::Unseen,
            };
            if let Some(standing) = standing {
                refuse_replayed_request(standing, outcome.message_id().is_some(), &verdict)?;
            }
            let request = match (scope.contact_sender(), standing, now_ms) {
                (
                    Some(sender),
                    Some(RequestStanding::New | RequestStanding::Open),
                    Some(now_ms),
                ) => keep_request_text_in(
                    writes,
                    sender,
                    &outcome,
                    &verdict,
                    now_ms,
                    self.network.as_ref(),
                )?,
                _ => false,
            };
            committed = Some(Committed {
                outcome,
                verdict,
                request,
            });
            Ok(also(writes)?)
        })?;
        committed.ok_or(ReceiveError::Contended)
    }

    /// Runs `writes` in one transaction behind the guard of `scope`; it is given whether the
    /// write of the contact removed a tombstone (never for a sibling, which stores no contact).
    fn transact_in_scope(
        &self,
        scope: &CommitScope<'_>,
        writes: impl FnOnce(&Transaction<'_>, bool) -> Result<(), StepError>,
    ) -> Result<(), ReceiveError> {
        match scope {
            CommitScope::Contact {
                sender,
                read,
                contact,
            } => self
                .profile
                .store_contact_flagged(sender.account_id(), *read, contact, writes)
                .map(drop)
                .map_err(StepError::of_contact_commit),
            CommitScope::Own { holder } => self
                .profile
                .transact_with::<_, StepError>(|transaction| {
                    self.ensure_own_holder(holder)?;
                    writes(transaction, false)
                })
                .map_err(StepError::of_own_commit)
                .map_err(contention),
        }
    }
}
