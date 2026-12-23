// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the chat port that deletes a contact.
//!
//! The account library removes the contact, its sessions, its queued copies
//! and the history of the chat in one transaction. The runtime then lets go
//! of what it kept for that contact in memory. The deletion takes the send
//! lock and the gate of the inbox loop, as a send does, so no send to the
//! contact is placed while its records go.

use pigeon_sdk::HandleError;
use pigeon_sdk::error::SdkError;

use super::account::Account;
use super::session::{ChatSession, SharedState};
use super::talk::one_send;
use crate::port::chat::{AccountKey, DeleteFault};

/// Why a contact was not deleted.
pub(super) const fn delete_fault(error: &HandleError) -> DeleteFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => DeleteFault::Closed,
        HandleError::Sdk(SdkError::UnknownContact) => DeleteFault::NotAContact,
        HandleError::Sdk(SdkError::Store(_)) => DeleteFault::Store,
        _ => DeleteFault::Unclassified,
    }
}

/// The port call `delete_contact`.
pub(super) async fn delete_contact(
    shared: &SharedState,
    key: AccountKey,
) -> Result<(), DeleteFault> {
    let (handle, account, lock, gate) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(DeleteFault::Closed)?;
        (
            session.handle.clone(),
            *session.accounts.get(&key).ok_or(DeleteFault::NotAContact)?,
            std::rc::Rc::clone(&session.send_lock),
            std::rc::Rc::clone(&session.loop_gate),
        )
    };
    one_send(&lock, &gate, async {
        handle
            .delete_contact(&account)
            .await
            .map_err(|error| delete_fault(&error))?;
        // In the same turn: what waits behind it finds no contact.
        if let Some(session) = shared.borrow_mut().session.as_mut() {
            forget(session, key);
        }
        Ok(())
    })
    .await
}

/// Lets go of everything the runtime kept in memory for `key`: the account
/// held for the UI, its username, the card of it that was read last, what was
/// asked of its nodes, what waits for it and the own messages to it that were
/// followed. The
/// accounts of the last search are no contact state: they stay, so the person
/// can add the contact again from them.
pub(super) fn forget<H: Account>(session: &mut ChatSession<H>, key: AccountKey) {
    session.accounts.remove(&key);
    session.by_card.remove(&key);
    session.fetched.remove(&key);
    session.usernames.remove(&key);
    if session
        .last_card
        .as_ref()
        .is_some_and(|card| AccountKey::new(*card.account_bytes()) == key)
    {
        session.last_card = None;
    }
    session.due.forget(key);
    session.follow.forget(key);
}

#[cfg(test)]
pub(super) mod tests;
