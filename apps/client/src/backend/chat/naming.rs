// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the chat port that gives a contact a name only this device
//! keeps.
//!
//! The account library checks the text (1 to 128 bytes, no control
//! character) and stores it in the profile file; it is never published or
//! sent. This module adds the one rule a front end owns: a name that draws
//! nothing is no name, the same rule a name the contact chose follows.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{AccountId, Handle, HandleError, LocalContactName, LocalContactNameError};

use super::session::SharedState;
use crate::port::chat::{AccountKey, AliasFault, LocalNameText};
use crate::text::names::first_visible;

/// Why a text is no name.
pub(super) const fn name_fault(error: LocalContactNameError) -> AliasFault {
    match error {
        LocalContactNameError::Empty => AliasFault::Empty,
        LocalContactNameError::TooLong => AliasFault::TooLong,
        LocalContactNameError::ControlCharacter => AliasFault::ControlCharacter,
        _ => AliasFault::Unclassified,
    }
}

/// Why the library did not store a name.
pub(super) const fn alias_fault(error: &HandleError) -> AliasFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => AliasFault::Closed,
        HandleError::Sdk(SdkError::UnknownContact) => AliasFault::NotAContact,
        HandleError::Sdk(SdkError::Store(_)) => AliasFault::Store,
        _ => AliasFault::Unclassified,
    }
}

/// The checked name for `text`, or why it is none. The library's rule runs
/// first, so a text it refuses is refused with its own reason.
pub(super) fn checked(text: &LocalNameText) -> Result<LocalContactName, AliasFault> {
    let name = LocalContactName::new(text.as_text()).map_err(name_fault)?;
    if first_visible(name.as_str()).is_none() {
        return Err(AliasFault::Empty);
    }
    Ok(name)
}

/// The handle and the account of the contact `key`.
fn held(shared: &SharedState, key: AccountKey) -> Result<(Handle, AccountId), AliasFault> {
    let state = shared.borrow();
    let session = state.session.as_ref().ok_or(AliasFault::Closed)?;
    Ok((
        session.handle.clone(),
        *session.accounts.get(&key).ok_or(AliasFault::NotAContact)?,
    ))
}

/// The port call `clear_alias`.
pub(super) async fn clear_alias(shared: &SharedState, key: AccountKey) -> Result<(), AliasFault> {
    let (handle, account) = held(shared, key)?;
    handle
        .clear_contact_local_name(&account)
        .await
        .map_err(|error| alias_fault(&error))
}

/// The port call `set_alias`.
pub(super) async fn set_alias(
    shared: &SharedState,
    key: AccountKey,
    text: &LocalNameText,
) -> Result<(), AliasFault> {
    let name = checked(text)?;
    let (handle, account) = held(shared, key)?;
    handle
        .set_contact_local_name(&account, name)
        .await
        .map_err(|error| alias_fault(&error))
}

#[cfg(test)]
mod tests;
