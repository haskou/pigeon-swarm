// SPDX-License-Identifier: AGPL-3.0-only
//! What the unlock does when this device was removed from the account, or when
//! the state of this device or the notices cannot be read. None of these opens
//! as a normal account.

use super::super::notices::Notices;
use super::super::{Effect, LockNote, Next, Refusal, Session, Stage};
use super::{Unlock, UnlockEvent, UnlockState, opened_session};
use crate::port::first_run::OpenAppFault;

/// `true` for the states of this file.
pub(super) const fn holds(state: UnlockState) -> bool {
    matches!(
        state,
        UnlockState::NotRead(_)
            | UnlockState::ReadingAgain(_)
            | UnlockState::OpeningToRead
            | UnlockState::OpenedToRead
    )
}

/// The gate after `event`, or why it is refused.
pub(super) fn on(unlock: Unlock, session: &Session, event: UnlockEvent) -> Result<Next, Refusal> {
    let to = |state| Next::to(Stage::Unlock(unlock.at(state)), session);
    match event {
        UnlockEvent::FoundRemoved(found, changes) if unlock.awaits_an_answer() => {
            let mut gate = unlock.at(UnlockState::OpeningToRead);
            gate.tier = Some(found.tier);
            let mut opened = opened_session(session, found.account_number, found.tier);
            opened.notices = Notices::at_unlock(true, changes);
            Ok(Next::to(Stage::Unlock(gate), &opened).then(Effect::OpenToRead))
        }
        // The session stays as it is: the account is not open yet, so the note
        // of a lock stays too.
        UnlockEvent::NotRead(found, unread) if unlock.awaits_an_answer() => {
            let mut gate = unlock.at(UnlockState::NotRead(unread));
            gate.tier = Some(found.tier);
            Ok(Next::to(Stage::Unlock(gate), session))
        }
        UnlockEvent::RetryPressed => {
            let UnlockState::NotRead(unread) = unlock.state else {
                return Err(Refusal::Unexpected);
            };
            Ok(to(UnlockState::ReadingAgain(unread)).then(Effect::ReadStateAgain))
        }
        // The account is still held: a read that failed opens nothing.
        UnlockEvent::Answered(Err(_)) => {
            let UnlockState::ReadingAgain(unread) = unlock.state else {
                return Err(Refusal::Unexpected);
            };
            Ok(to(UnlockState::NotRead(unread)))
        }
        // The account is closed, and the gate asks for the password again. While
        // the read runs the lock waits, so no late answer meets a later unlock.
        UnlockEvent::LockPressed if matches!(unlock.state, UnlockState::NotRead(_)) => {
            // The removal that led to this unlock stays the cause that is said. The
            // password is known: it just opened the account.
            let locked = Session::after_lock(LockNote {
                removed: session.lock_note().is_some_and(|note| note.removed),
                ..LockNote::default()
            });
            let gate = Unlock::fresh(unlock.tier);
            Ok(Next::to(Stage::Unlock(gate), &locked).then(Effect::CloseUnlocked))
        }
        UnlockEvent::AppOpened(answer) if unlock.state == UnlockState::OpeningToRead => {
            Ok(to(match answer {
                Ok(()) => UnlockState::OpenedToRead,
                Err(OpenAppFault::NotOpen | OpenAppFault::Unclassified) => {
                    UnlockState::HandOverFailed
                }
            }))
        }
        UnlockEvent::Submitted
        | UnlockEvent::RevealToggled
        | UnlockEvent::TryAnywayPressed
        | UnlockEvent::RaiseStarted
        | UnlockEvent::BackPressed
        | UnlockEvent::RestorePressed
        | UnlockEvent::LinkPressed
        | UnlockEvent::ClosePressed
        | UnlockEvent::OldStoreGonePressed
        | UnlockEvent::OldStoreGoneCancelled
        | UnlockEvent::OldStoreGoneConfirmed
        | UnlockEvent::Answered(Ok(_))
        | UnlockEvent::FoundUnfinished(..)
        | UnlockEvent::FoundStoppedRestore(_)
        | UnlockEvent::FoundRemoved(..)
        | UnlockEvent::NotRead(..)
        | UnlockEvent::LockPressed
        | UnlockEvent::AppOpened(_) => Err(Refusal::Unexpected),
    }
}
