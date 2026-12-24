// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port about the trust in a contact, or in the sender of
//! a message request: its safety number, and the comparison of a typed number.
//!
//! The comparison is the account library's: the client hands it the text as
//! typed and never compares digits itself. A contact whose keys changed is
//! reconfirmed instead, as the library asks. The answer is the trust the
//! library stores after the call, read back: the client never says
//! "verified" on its own.
//!
//! The trust read last for each contact is kept while the account is open
//! ([`trust_now`]): a read that finds another one tells the UI, so the lists, the
//! warning over the composer and the lines of the messages say the same.

use pigeon_sdk::error::TrustError;
use pigeon_sdk::{AccountId, Handle, HandleError, TypedSafetyNumber};

use super::account::Account;
use super::delivery::follow_rows;
use super::list::read_trust;
use super::mapping::{number_fault, trust_read, typed_number_fault};
use super::session::SharedState;
use crate::port::chat::{AccountKey, ChatEvent, NumberFault, SafetyNumber, Trust, TypedNumber};

/// Keeps `trust`, just read for the contact `key`. The UI reads its lists again
/// when it is another one than the one read before.
pub(super) fn trust_found<A: Account>(shared: &SharedState<A>, key: AccountKey, trust: Trust) {
    let mut state = shared.borrow_mut();
    let Some(session) = state.session.as_mut() else {
        return;
    };
    let before = session.trusts.insert(key, trust);
    if before.is_some_and(|before| before != trust) {
        state.emit(ChatEvent::ContactsChanged);
    }
}

/// The trust in the contact `key` now, read from the store alone; `None` when it
/// is no contact of the session or the account closed.
pub(super) async fn trust_now(
    shared: &SharedState,
    handle: &Handle,
    key: AccountKey,
) -> Option<Trust> {
    let account = {
        let state = shared.borrow();
        *state.session.as_ref()?.accounts.get(&key)?
    };
    let trust = read_trust(handle, &account).await.ok()?;
    trust_found(shared, key, trust);
    Some(trust)
}

/// The handle and the account of `key`: a contact, or the sender of a message
/// request, whose number is compared before the accept.
fn contact(shared: &SharedState, key: AccountKey) -> Result<(Handle, AccountId), NumberFault> {
    let state = shared.borrow();
    let session = state.session.as_ref().ok_or(NumberFault::Closed)?;
    let account = session
        .accounts
        .get(&key)
        .or_else(|| session.requests.get(&key))
        .copied()
        .ok_or(NumberFault::NotAContact)?;
    Ok((session.handle.clone(), account))
}

/// The port call `safety_number`.
pub(super) async fn safety_number(
    shared: &SharedState,
    key: AccountKey,
) -> Result<SafetyNumber, NumberFault> {
    let (handle, account) = contact(shared, key)?;
    let number = handle
        .contact_safety_number(&account)
        .await
        .map_err(|error| number_fault(&error))?;
    SafetyNumber::from_digits(number.digits()).ok_or(NumberFault::Unclassified)
}

/// The port call `verify`.
pub(super) async fn verify(
    shared: &SharedState,
    key: AccountKey,
    typed: &TypedNumber,
) -> Result<Trust, NumberFault> {
    let (handle, account) = contact(shared, key)?;
    let typed = typed.as_text();
    let number = TypedSafetyNumber::new(typed).map_err(typed_number_fault)?;
    match handle.verify_contact(&account, number).await {
        Ok(()) => {}
        Err(HandleError::Trust(TrustError::ReconfirmRequired)) => handle
            .reconfirm_contact(
                &account,
                TypedSafetyNumber::new(typed).map_err(typed_number_fault)?,
            )
            .await
            .map_err(|error| number_fault(&error))?,
        Err(error) => return Err(number_fault(&error)),
    }
    // Sending may have been paused for the changed keys: it goes on now.
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.due.lift(key);
    }
    let read = handle
        .contact_trust(&account)
        .await
        .map_err(|error| number_fault(&error))?;
    let trust = trust_read(read);
    // The answer tells the trust. What it held back says so no more.
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.trusts.insert(key, trust);
    }
    follow_rows(shared, &handle).await;
    Ok(trust)
}
