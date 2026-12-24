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

use std::future::Future;

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{
    AccountId, Handle, HandleError, MAX_RETENTION_ROWS, MIN_RETENTION_ROWS, RetentionSetting,
};

use super::account::Account;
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

/// What the history of the open account takes and keeps, read from its store.
/// The library handle serves it in the app, a double in the tests.
pub(super) trait History {
    /// How full the whole history is. The library reports it beside the
    /// conversation with any one account; the caller names its own, which an
    /// open account always has.
    fn fullness(&self, own: &AccountId) -> impl Future<Output = Result<Fullness, HandleError>>;

    /// How many of the newest messages each chat keeps, or none when it keeps
    /// every one.
    fn retention(&self) -> impl Future<Output = Result<Option<KeepNewest>, HandleError>>;
}

impl History for Handle {
    async fn fullness(&self, own: &AccountId) -> Result<Fullness, HandleError> {
        let usage = self.history_usage(own).await?;
        Ok(Fullness::of(usage.profile_charged(), usage.profile_bound()))
    }

    async fn retention(&self) -> Result<Option<KeepNewest>, HandleError> {
        let setting = self.history_retention().await?;
        Ok(setting.and_then(|setting| KeepNewest::new(setting.rows()).ok()))
    }
}

/// The port call `history_space`. It needs no contact: the lists of the session
/// may still be unread, and a history that was not measured is a fault, never
/// an empty one.
pub(super) async fn history_space<H: Account + History>(
    shared: &SharedState<H>,
) -> Result<Space, SpaceFault> {
    let (handle, own) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(SpaceFault::Closed)?;
        (session.handle.clone(), session.own)
    };
    let fault = |error| space_fault(&error);
    Ok(Space {
        fullness: handle.fullness(&own).await.map_err(fault)?,
        keep: handle.retention().await.map_err(fault)?,
    })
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
