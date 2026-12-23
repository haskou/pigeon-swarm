// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port about the trust in a contact, or in the sender of
//! a message request: its safety number, and the comparison of a typed number.
//!
//! The comparison is the account library's: the client hands it the text as
//! typed and never compares digits itself. A contact whose keys changed is
//! reconfirmed instead, as the library asks. The answer is the trust the
//! library stores after the call, read back: the client never says
//! "verified" on its own.

use pigeon_sdk::error::TrustError;
use pigeon_sdk::{AccountId, Handle, HandleError, TypedSafetyNumber};

use super::mapping::{number_fault, trust_read, typed_number_fault};
use super::session::SharedState;
use crate::port::chat::{AccountKey, NumberFault, SafetyNumber, Trust, TypedNumber};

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
    Ok(trust_read(read))
}
