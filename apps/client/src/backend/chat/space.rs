// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port about the room the history takes: deleting the
//! history of one chat, how full the history is, and how many of the newest
//! messages each chat keeps.
//!
//! Each call is one call of the account library; the client keeps no copy of
//! the retention and no count of messages (the library gives bytes only). A
//! deletion takes the send lock and the gate of the inbox loop, as a send
//! does, so no send of that chat runs against a history that is going away, and
//! it lets go of the messages of that chat that were followed.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{
    AccountId, Handle, HandleError, MAX_RETENTION_ROWS, MIN_RETENTION_ROWS, RetentionSetting,
};

use super::session::SharedState;
use super::talk::one_send;
use crate::port::chat::AccountKey;
use crate::port::space::{
    ClearFault, Fullness, KEEP_MAX, KEEP_MIN, KeepFault, KeepNewest, Space, SpaceFault,
};

// The bounds of the port are the bounds of the library: one value each.
const _: () = assert!(KEEP_MIN == MIN_RETENTION_ROWS && KEEP_MAX == MAX_RETENTION_ROWS);

/// Why the history of a chat was not deleted.
pub(super) const fn clear_fault(error: &HandleError) -> ClearFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => ClearFault::Closed,
        HandleError::HistoryDamaged => ClearFault::Damaged,
        HandleError::Sdk(SdkError::Store(_)) => ClearFault::Store,
        _ => ClearFault::Unclassified,
    }
}

/// Why the space or the retention was not read.
pub(super) const fn space_fault(error: &HandleError) -> SpaceFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => SpaceFault::Closed,
        HandleError::HistoryDamaged => SpaceFault::Damaged,
        HandleError::Sdk(SdkError::Store(_)) => SpaceFault::Store,
        _ => SpaceFault::Unclassified,
    }
}

/// Why the retention was not set.
pub(super) const fn keep_fault(error: &HandleError) -> KeepFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => KeepFault::Closed,
        HandleError::Sdk(SdkError::Store(_)) => KeepFault::Store,
        _ => KeepFault::Unclassified,
    }
}

/// The setting of the library that stands for `keep`; `None` when the count
/// is outside the library's range, which a [`KeepNewest`] never is.
fn setting_of(keep: KeepNewest) -> Option<RetentionSetting> {
    RetentionSetting::new(keep.rows()).ok()
}

/// The port call `delete_history`.
pub(super) async fn delete_history(
    shared: &SharedState,
    key: AccountKey,
) -> Result<(), ClearFault> {
    let (handle, account, lock, gate) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(ClearFault::Closed)?;
        (
            session.handle.clone(),
            *session.accounts.get(&key).ok_or(ClearFault::NotAContact)?,
            std::rc::Rc::clone(&session.send_lock),
            std::rc::Rc::clone(&session.loop_gate),
        )
    };
    // The library queues the deletion at the call, so the call waits for the turn.
    let step = async { handle.delete_conversation(&account).await };
    one_send(&lock, &gate, step)
        .await
        .map_err(|error| clear_fault(&error))?;
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.follow.forget(key);
    }
    Ok(())
}

/// The port call `history_space`.
pub(super) async fn history_space(shared: &SharedState) -> Result<Space, SpaceFault> {
    let (handle, account) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(SpaceFault::Closed)?;
        (
            session.handle.clone(),
            session
                .accounts
                .listed()
                .first()
                .map(|(_, account)| *account),
        )
    };
    let fullness = usage_of(&handle, account).await?;
    let keep = handle
        .history_retention()
        .await
        .map_err(|error| space_fault(&error))?
        .and_then(|setting| KeepNewest::new(setting.rows()).ok());
    Ok(Space { fullness, keep })
}

/// How full the history is. The library reports the whole history beside any
/// one chat, so the chat asked about is the first contact the runtime holds;
/// with no contact there is no history.
async fn usage_of(handle: &Handle, account: Option<AccountId>) -> Result<Fullness, SpaceFault> {
    let Some(account) = account else {
        return Ok(Fullness::EMPTY);
    };
    let usage = handle
        .history_usage(&account)
        .await
        .map_err(|error| space_fault(&error))?;
    Ok(Fullness::of(usage.profile_charged(), usage.profile_bound()))
}

/// The port call `set_keep`.
pub(super) async fn set_keep(
    shared: &SharedState,
    keep: Option<KeepNewest>,
) -> Result<(), KeepFault> {
    let handle = {
        let state = shared.borrow();
        state
            .session
            .as_ref()
            .ok_or(KeepFault::Closed)?
            .handle
            .clone()
    };
    let setting = match keep {
        Some(keep) => Some(setting_of(keep).ok_or(KeepFault::Unclassified)?),
        None => None,
    };
    handle
        .set_history_retention(setting)
        .await
        .map_err(|error| keep_fault(&error))
}

#[cfg(test)]
mod tests;
