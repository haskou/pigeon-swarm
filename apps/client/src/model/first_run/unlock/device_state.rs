// SPDX-License-Identifier: AGPL-3.0-only
//! What the unlock does when this device was removed from the account, or when
//! the state of this device cannot be read. Neither opens as a normal account.

use super::super::{Effect, LockNote, Next, Refusal, Session, Stage};
use super::{Unlock, UnlockEvent, UnlockState, opened_session};
use crate::port::first_run::OpenAppFault;

/// `true` for the states of this file.
pub(super) const fn holds(state: UnlockState) -> bool {
    matches!(
        state,
        UnlockState::StateNotRead
            | UnlockState::ReadingState
            | UnlockState::OpeningToRead
            | UnlockState::OpenedToRead
    )
}

/// The gate after `event`, or why it is refused.
pub(super) fn on(unlock: Unlock, session: &Session, event: UnlockEvent) -> Result<Next, Refusal> {
    let to = |state| Next::to(Stage::Unlock(unlock.at(state)), session);
    match event {
        UnlockEvent::FoundRemoved(found) if unlock.awaits_an_answer() => {
            let gate = unlock.at(UnlockState::OpeningToRead);
            let opened = opened_session(session, found.account_number, found.tier);
            Ok(Next::to(Stage::Unlock(gate), &opened).then(Effect::OpenToRead))
        }
        // The session stays as it is: the account is not open yet, so the note
        // of a lock stays too.
        UnlockEvent::StateNotRead(found) if unlock.awaits_an_answer() => {
            let mut gate = unlock.at(UnlockState::StateNotRead);
            gate.tier = Some(found.tier);
            Ok(Next::to(Stage::Unlock(gate), session))
        }
        UnlockEvent::RetryPressed if unlock.state == UnlockState::StateNotRead => {
            Ok(to(UnlockState::ReadingState).then(Effect::ReadStateAgain))
        }
        // The account is still held: a read that failed opens nothing.
        UnlockEvent::Answered(Err(_)) if unlock.state == UnlockState::ReadingState => {
            Ok(to(UnlockState::StateNotRead))
        }
        // The account is closed, and the gate asks for the password again. While
        // the state is read the lock waits, so no late answer meets a later unlock.
        UnlockEvent::LockPressed if unlock.state == UnlockState::StateNotRead => {
            let note = LockNote {
                draft_dropped: false,
            };
            let locked = Session::after_lock(note);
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
        | UnlockEvent::RetryPressed
        | UnlockEvent::TryAnywayPressed
        | UnlockEvent::RaiseStarted
        | UnlockEvent::BackPressed
        | UnlockEvent::RestorePressed
        | UnlockEvent::LinkPressed
        | UnlockEvent::ClosePressed
        | UnlockEvent::Answered(_)
        | UnlockEvent::FoundUnfinished(..)
        | UnlockEvent::FoundRemoved(_)
        | UnlockEvent::StateNotRead(_)
        | UnlockEvent::LockPressed
        | UnlockEvent::AppOpened(_) => Err(Refusal::Unexpected),
    }
}
