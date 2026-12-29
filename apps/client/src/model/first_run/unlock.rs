// SPDX-License-Identifier: AGPL-3.0-only
//! Unlock: the password of the account that is already in the profile folder
//! (design "Unlock and restore", UL-01 to UL-12).
//!
//! The gate is a stage of the first run. The launch check leads here when the
//! folder holds an account, and so does "Create a new account" on such a
//! folder. An attempt is one submit of the password form: the password travels
//! beside [`Effect::Unlock`], never in the model, and the form is replaced by
//! an empty one after it, whatever came of it.
//!
//! Rules of this file:
//!
//! - One attempt at a time: only a state that shows the password form takes a
//!   submit. Any other state refuses it, and the handler drops the password.
//! - No counter, no lockout, no timer: a failed attempt leaves nothing behind
//!   but the state that says what happened.
//! - "Retry" and "Try again" lead back to an empty form. Nothing is sent again
//!   without a new submit.
//! - A cause the account library does not tell apart is [`Why::NotKnown`],
//!   never a guess at a class; a key store that cannot answer is never shown as
//!   a lost key, and nothing is wiped or changed by a refusal.
//! - When another key store answers, "Retry" is the suggested action. Only the
//!   confirm of "The old key store is gone" makes the restore the suggested
//!   one, and "Retry" stays. That choice is held by the state alone: it is
//!   written nowhere, it removes nothing, and the next refusal starts without it.
//! - "Try anyway" covers one attempt: it leads to a password form, and only
//!   the submit of that form skips the memory check. "Back" on that form sends
//!   nothing and returns to the refusal. The model keeps no choice: while that
//!   attempt is under way the state only remembers which attempt it is, so a
//!   wrong password can say that the one attempt is spent, and the next submit
//!   after any answer is a checked one.
//! - While the library raises the cost of the key, the screen says so
//!   ([`UnlockState::Improving`]) and nothing else changes: the answer that
//!   follows is handled as if the notice had not come.
//! - An opened account goes straight to the app on the node its encrypted
//!   profile keeps, after a start and after a lock alike. Only an account that
//!   keeps no node, or one that cannot be read, goes to the node step: the first
//!   node the settings file lists is then in the field, and is used only after
//!   the person checked it and chose it. The hand-over waits on the gate in
//!   [`UnlockState::Opening`].
//! - An account that is not finished is no fault and is not opened: it leads to
//!   the screens of the finishing stage (`finishing::unfinished`).
//! - A restore that stopped half way is no fault and no account: it leads to
//!   the screen that says so and to the steps that finish it
//!   (`restore::attempt::stopped`).
//! - "Restore from seed" starts nothing in this folder: it leads to the screen
//!   that says how to restore in a new one (`restore::new_folder`), and "Back"
//!   returns to the same state.
//! - The account of a device that was removed asks for no node: it goes to the
//!   app for reading only ([`UnlockState::OpenedToRead`]). An account whose
//!   device state or whose notices cannot be read stays closed on this gate:
//!   both are read again, or the account is locked.
//! - The changes of the own devices come with the answer of the unlock, before
//!   the step to a node: they are on screen first ([`super::notices`]).
//! - The gate that follows a lock says what is new after it
//!   ([`super::LockNote`]); the note stays until an unlock opens the account.

mod device_state;

use super::notices::Notices;
use super::{
    CameFrom, Effect, Next, NodeStep, Refusal, Session, Stage, Step, finishing, restore, strings,
    welcome,
};
use crate::port::first_run::{
    AccountNode, AccountNumber, HeldAccount, MemorySize, OpenAppFault, OpenStop, SavedNode, Tier,
    Unfinished, UnlockFault, UnlockPolicy, Unlocked,
};
use crate::port::notices::{NotRead, OwnChange, Unread};

/// The unlock gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unlock {
    /// The protection the key file names, when it is known before the
    /// password; once the account is open, the protection it names.
    pub tier: Option<Tier>,
    /// Where the unlock stands.
    pub state: UnlockState,
    /// The password field shows its text.
    pub revealed: bool,
}

/// Where the unlock stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockState {
    /// The password form, before an attempt or after a refused password.
    Form {
        /// Why the last attempt did not open the account.
        problem: Option<Problem>,
    },
    /// The password form after the node confirmed the account and the account
    /// did not start: the screen says why the password is asked.
    FormAfterSend,
    /// The password form after "Try anyway": the next submit is one attempt
    /// that runs the derivation with less free memory than it asks for. The
    /// password is typed again, as after Retry; the choice is for this one
    /// submit and is kept nowhere else. The amounts are those of the refusal,
    /// so "Back" returns to the same screen.
    FormTryAnyway {
        /// What the derivation needs.
        needed: MemorySize,
        /// What was free then.
        available: MemorySize,
    },
    /// The backend opens the account under the typed password.
    Unlocking,
    /// The attempt after "Try anyway" is under way. It shows what
    /// [`UnlockState::Unlocking`] shows; it exists so that a refused password
    /// after that one attempt can say so. It holds no choice: the backend
    /// holds that.
    UnlockingAnyway,
    /// The backend opens the account and began to improve the protection of
    /// its key: the rest of the attempt takes a few seconds longer.
    Improving,
    /// [`UnlockState::Improving`] during the attempt after "Try anyway".
    ImprovingAnyway,
    /// The account is open and has its node; the backend hands it to the
    /// app.
    Opening,
    /// Not enough free memory to derive the key.
    MemoryShort {
        /// What the derivation needs.
        needed: MemorySize,
        /// What is free now.
        available: MemorySize,
    },
    /// The computer did not give the memory the derivation asked for.
    AllocFailed,
    /// The key store of the system cannot answer now.
    KeyStoreTemporary,
    /// The key store that answered is not the one the account was set up with.
    AnotherKeyStore {
        /// The person confirmed that the old key store is gone: the restore is
        /// the suggested action, and "Retry" stays.
        old_store_gone: bool,
    },
    /// The question "Is the old key store gone?" is open over
    /// [`UnlockState::AnotherKeyStore`].
    AskingOldStoreGone,
    /// The key store of the system answered with something unexpected.
    KeyStoreAdapterFault,
    /// The key store gives the key to the build that stored it, not to this
    /// one.
    KeyOfAnotherBuild,
    /// The key that protects the data is no longer on this computer.
    KeyLost,
    /// A record of the account is stored and cannot be read.
    Damaged,
    /// Another process has this profile open.
    OpenElsewhere,
    /// This build opens no account on this operating system.
    TargetRefused,
    /// The account did not open, for a cause that needs no screen of its own.
    NotOpened(Why),
    /// The account opened, but the app could not take it.
    HandOverFailed(OpenAppFault),
    /// The app holds the open account.
    Opened,
    /// The account opened, and this cannot be read. The backend holds the
    /// account, and nothing of it runs.
    NotRead(Unread),
    /// The state of this device and the changes are read again.
    ReadingAgain(Unread),
    /// This device was removed from the account: the backend hands the account
    /// to the app for reading only.
    OpeningToRead,
    /// The app holds the account of a removed device, for reading only.
    OpenedToRead,
}

/// Why the account did not open, on the screen that keeps the password form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The account library or the start of the session names the cause.
    Stopped(OpenStop),
    /// The app already holds an open account.
    Busy,
    /// The cause is not told apart.
    NotKnown,
}

/// Why the last attempt of the form did not open the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// The password or the factor is not the right one.
    WrongPassword,
    /// The password is not the right one, and the attempt was the one after
    /// "Try anyway": the screen says that the next attempt checks the memory
    /// again. Display only; the next submit is a checked one like any other.
    WrongPasswordAfterOneAttempt,
}

/// What can happen on the unlock gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockEvent {
    /// "Unlock". The password travels beside the effect, never in here.
    Submitted,
    /// Show or Hide of the password field.
    RevealToggled,
    /// "Retry" or "Try again": back to an empty form.
    RetryPressed,
    /// "Back" on the form after "Try anyway".
    BackPressed,
    /// "Try anyway" after a short memory.
    TryAnywayPressed,
    /// The backend began to improve the protection of the key while it opens
    /// the account.
    RaiseStarted,
    /// "Restore from seed".
    RestorePressed,
    /// "Link with another device".
    LinkPressed,
    /// "Close Pigeon Swarm".
    ClosePressed,
    /// "The old key store is gone": opens the question.
    OldStoreGonePressed,
    /// The question: "Cancel", the close button, the backdrop, the Escape key.
    OldStoreGoneCancelled,
    /// The question: "Yes, it is gone".
    OldStoreGoneConfirmed,
    /// The backend opened the account, or could not.
    Answered(Result<Unlocked, UnlockFault>),
    /// The password is right, and the account in the folder is not finished.
    /// The protection is the one the opened account names.
    FoundUnfinished(Unfinished, Tier),
    /// The password is right, and a restore stopped half way in the folder.
    /// With it, the first node of the settings file.
    FoundStoppedRestore(Option<SavedNode>),
    /// The password is right, and this device was removed from the account.
    /// With it, the changes that wait for an answer.
    FoundRemoved(HeldAccount, Result<Vec<OwnChange>, NotRead>),
    /// The password is right, and this cannot be read.
    NotRead(HeldAccount, Unread),
    /// "Lock Pigeon Swarm" while something cannot be read.
    LockPressed,
    /// The backend handed the open account to the app, or could not.
    AppOpened(Result<(), OpenAppFault>),
}

impl UnlockEvent {
    /// `true` for the submit of the password form.
    pub(super) const fn submits_the_form(&self) -> bool {
        match self {
            Self::Submitted => true,
            Self::RevealToggled
            | Self::RetryPressed
            | Self::TryAnywayPressed
            | Self::RestorePressed
            | Self::LinkPressed
            | Self::ClosePressed
            | Self::OldStoreGonePressed
            | Self::OldStoreGoneCancelled
            | Self::OldStoreGoneConfirmed
            | Self::RaiseStarted
            | Self::BackPressed
            | Self::Answered(_)
            | Self::FoundUnfinished(..)
            | Self::FoundStoppedRestore(_)
            | Self::FoundRemoved(..)
            | Self::NotRead(..)
            | Self::LockPressed
            | Self::AppOpened(_) => false,
        }
    }
}

impl Unlock {
    /// The gate before any attempt, for a key file that names `tier`.
    #[must_use]
    pub const fn fresh(tier: Option<Tier>) -> Self {
        Self {
            tier,
            state: UnlockState::Form { problem: None },
            revealed: false,
        }
    }

    /// This gate in the state `state`, with the field masked.
    pub(super) const fn at(self, state: UnlockState) -> Self {
        Self {
            tier: self.tier,
            state,
            revealed: false,
        }
    }

    /// `true` when the state shows the password form and takes a submit.
    #[must_use]
    pub const fn takes_a_password(self) -> bool {
        matches!(
            self.state,
            UnlockState::Form { .. }
                | UnlockState::FormAfterSend
                | UnlockState::FormTryAnyway { .. }
                | UnlockState::OpenElsewhere
                | UnlockState::NotOpened(_)
        )
    }

    /// `true` when the state offers "Retry" or "Try again".
    #[must_use]
    pub const fn offers_retry(self) -> bool {
        matches!(
            self.state,
            UnlockState::MemoryShort { .. }
                | UnlockState::AllocFailed
                | UnlockState::KeyStoreTemporary
                | UnlockState::AnotherKeyStore { .. }
                | UnlockState::KeyOfAnotherBuild
        )
    }

    /// `true` while the question about the old key store is open.
    #[must_use]
    pub const fn asks_about_the_old_store(self) -> bool {
        matches!(self.state, UnlockState::AskingOldStoreGone)
    }

    /// `true` while the backend opens the account or reads the state of this
    /// device: the answer is what the state waits for.
    #[must_use]
    pub const fn awaits_an_answer(self) -> bool {
        matches!(
            self.state,
            UnlockState::Unlocking
                | UnlockState::UnlockingAnyway
                | UnlockState::Improving
                | UnlockState::ImprovingAnyway
                | UnlockState::ReadingAgain(_)
        )
    }

    /// `true` while the attempt under way is the one after "Try anyway".
    #[must_use]
    pub const fn is_the_attempt_after_try_anyway(self) -> bool {
        matches!(
            self.state,
            UnlockState::UnlockingAnyway | UnlockState::ImprovingAnyway
        )
    }

    /// The amounts of the refusal for memory this state shows.
    #[must_use]
    pub const fn short_memory(self) -> Option<(MemorySize, MemorySize)> {
        if let UnlockState::MemoryShort { needed, available } = self.state {
            Some((needed, available))
        } else {
            None
        }
    }

    /// The amounts of the refusal for memory that the form after "Try anyway"
    /// came from.
    #[must_use]
    pub const fn try_anyway_sizes(self) -> Option<(MemorySize, MemorySize)> {
        if let UnlockState::FormTryAnyway { needed, available } = self.state {
            Some((needed, available))
        } else {
            None
        }
    }

    /// `true` while the backend holds an account that the password opened and
    /// of which something cannot be read.
    #[must_use]
    pub(super) const fn holds_an_unread_account(self) -> bool {
        matches!(
            self.state,
            UnlockState::NotRead(_) | UnlockState::ReadingAgain(_)
        )
    }

    /// `true` once the app holds the open account.
    #[must_use]
    pub const fn is_opened(self) -> bool {
        matches!(self.state, UnlockState::Opened)
    }

    /// `true` once the app holds the account of a removed device, for reading
    /// only.
    #[must_use]
    pub const fn is_opened_to_read(self) -> bool {
        matches!(self.state, UnlockState::OpenedToRead)
    }
}

/// The state that says what an unlock fault means.
pub(super) const fn after_fault(fault: UnlockFault) -> UnlockState {
    match fault {
        UnlockFault::WrongPasswordOrFactor => UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
        UnlockFault::MemoryShort { needed, available } => {
            UnlockState::MemoryShort { needed, available }
        }
        UnlockFault::AllocFailed => UnlockState::AllocFailed,
        UnlockFault::KeyStoreTemporary => UnlockState::KeyStoreTemporary,
        UnlockFault::AnotherKeyStore => another_store(false),
        UnlockFault::KeyStoreAdapterFault => UnlockState::KeyStoreAdapterFault,
        UnlockFault::KeyOfAnotherBuild => UnlockState::KeyOfAnotherBuild,
        UnlockFault::KeyLost => UnlockState::KeyLost,
        UnlockFault::Damaged => UnlockState::Damaged,
        UnlockFault::OpenElsewhere => UnlockState::OpenElsewhere,
        UnlockFault::TargetRefused => UnlockState::TargetRefused,
        UnlockFault::Stopped(stop) => UnlockState::NotOpened(Why::Stopped(stop)),
        UnlockFault::Busy => UnlockState::NotOpened(Why::Busy),
        // An unfinished creation leads to the welcome before it comes here.
        UnlockFault::Unclassified | UnlockFault::IncompleteCreation => {
            UnlockState::NotOpened(Why::NotKnown)
        }
    }
}

/// The unlock events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: UnlockEvent) -> Step {
    match stage {
        Stage::Unlock(unlock) => on(*unlock, session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_) => Err(Refusal::WrongStage),
    }
}

/// The account is open: it goes to the app on the node it keeps, or the node
/// step asks for one.
fn opened(unlock: Unlock, session: &Session, answer: Unlocked) -> Next {
    let mut opened = opened_session(session, answer.account_number, answer.tier);
    opened.notices = Notices::at_unlock(false, Ok(answer.changes));
    let step = match answer.node {
        AccountNode::Kept(kept) => {
            let address = kept.address().clone();
            opened.node = Some(address.clone());
            let gate = Unlock {
                tier: opened.tier,
                ..unlock.at(UnlockState::Opening)
            };
            return Next::to(Stage::Unlock(gate), &opened).then(Effect::OpenUnlocked(address));
        }
        AccountNode::None { listed } => NodeStep::for_account_with_no_node(listed.as_ref()),
        AccountNode::Unreadable => NodeStep::for_account_with_unread_node(),
    };
    Next::to(Stage::Node(step), &opened)
}

/// The state after the app took the opened account, or did not.
const fn after_the_hand_over(answer: Result<(), OpenAppFault>) -> UnlockState {
    match answer {
        Ok(()) => UnlockState::Opened,
        Err(fault) => UnlockState::HandOverFailed(fault),
    }
}

fn on(unlock: Unlock, session: &Session, event: UnlockEvent) -> Step {
    let to = |state| Next::to(Stage::Unlock(unlock.at(state)), session);
    match event {
        // The one submit after "Try anyway" is the one attempt that skips the
        // memory check; every other submit checks it.
        UnlockEvent::Submitted if matches!(unlock.state, UnlockState::FormTryAnyway { .. }) => {
            Ok(to(UnlockState::UnlockingAnyway).then(Effect::Unlock(UnlockPolicy::TryAnyway)))
        }
        UnlockEvent::Submitted if unlock.takes_a_password() => {
            Ok(to(UnlockState::Unlocking).then(Effect::Unlock(UnlockPolicy::Checked)))
        }
        UnlockEvent::Submitted => Err(Refusal::Busy),
        UnlockEvent::RevealToggled if unlock.takes_a_password() => {
            let mut next = unlock;
            next.revealed = !unlock.revealed;
            Ok(Next::to(Stage::Unlock(next), session))
        }
        UnlockEvent::RetryPressed if unlock.offers_retry() => {
            Ok(to(UnlockState::Form { problem: None }))
        }
        UnlockEvent::FoundRemoved(..) | UnlockEvent::NotRead(..) | UnlockEvent::LockPressed => {
            device_state::on(unlock, session, event)
        }
        UnlockEvent::RetryPressed | UnlockEvent::Answered(Err(_)) | UnlockEvent::AppOpened(_)
            if device_state::holds(unlock.state) =>
        {
            device_state::on(unlock, session, event)
        }
        UnlockEvent::RaiseStarted if unlock.state == UnlockState::Unlocking => {
            Ok(to(UnlockState::Improving))
        }
        UnlockEvent::RaiseStarted if unlock.state == UnlockState::UnlockingAnyway => {
            Ok(to(UnlockState::ImprovingAnyway))
        }
        UnlockEvent::Answered(answer) if unlock.awaits_an_answer() => {
            let after_one_attempt = unlock.is_the_attempt_after_try_anyway();
            Ok(match answer {
                Ok(answer) => opened(unlock, session, answer),
                // The folder holds no account: the person starts again from the welcome.
                Err(UnlockFault::IncompleteCreation) => return Ok(welcome::interrupted(session)),
                // Only the words change: the next submit is a checked one.
                Err(UnlockFault::WrongPasswordOrFactor) if after_one_attempt => {
                    to(UnlockState::Form {
                        problem: Some(Problem::WrongPasswordAfterOneAttempt),
                    })
                }
                Err(fault) => to(after_fault(fault)),
            })
        }
        UnlockEvent::FoundUnfinished(found, tier) if unlock.awaits_an_answer() => {
            let mut held = session.unlocked();
            held.tier = Some(tier);
            Ok(finishing::unfinished(found, None, &held))
        }
        UnlockEvent::FoundStoppedRestore(listed) if unlock.awaits_an_answer() => {
            Ok(restore::attempt::stopped(listed, unlock.tier, session))
        }
        UnlockEvent::AppOpened(answer) if unlock.state == UnlockState::Opening => {
            Ok(to(after_the_hand_over(answer)))
        }
        // "Try anyway": the password is typed again, and the next submit is
        // the one attempt that runs the derivation with less free memory than
        // it asks for.
        UnlockEvent::TryAnywayPressed => unlock
            .short_memory()
            .map_or(Err(Refusal::Unexpected), |(needed, available)| {
                Ok(to(UnlockState::FormTryAnyway { needed, available }))
            }),
        // Back from the form after "Try anyway": nothing was sent and nothing
        // is spent, so the screen of the refusal comes back as it was.
        UnlockEvent::BackPressed => unlock
            .try_anyway_sizes()
            .map_or(Err(Refusal::Unexpected), |(needed, available)| {
                Ok(to(UnlockState::MemoryShort { needed, available }))
            }),
        // The three presses about the old key store change this state and
        // nothing else: no file, no record and no item of a key store.
        UnlockEvent::OldStoreGonePressed if unlock.state == another_store(false) => {
            Ok(to(UnlockState::AskingOldStoreGone))
        }
        UnlockEvent::OldStoreGoneCancelled if unlock.asks_about_the_old_store() => {
            Ok(to(another_store(false)))
        }
        UnlockEvent::OldStoreGoneConfirmed if unlock.asks_about_the_old_store() => {
            Ok(to(another_store(true)))
        }
        // The gate stands over a folder with account data.
        UnlockEvent::RestorePressed if offers_restore(unlock.state) => Ok(
            restore::new_folder::shown(CameFrom::Unlock(unlock.at(unlock.state)), session),
        ),
        // Not built yet: link this device with another device of the account.
        UnlockEvent::LinkPressed if unlock.state == UnlockState::KeyLost => {
            Err(Refusal::NotBuilt(strings::LINK_DEVICE))
        }
        UnlockEvent::ClosePressed if unlock.state == UnlockState::KeyStoreAdapterFault => {
            Ok(to(unlock.state).then(Effect::CloseApp))
        }
        UnlockEvent::RevealToggled
        | UnlockEvent::RetryPressed
        | UnlockEvent::RestorePressed
        | UnlockEvent::LinkPressed
        | UnlockEvent::ClosePressed
        | UnlockEvent::OldStoreGonePressed
        | UnlockEvent::OldStoreGoneCancelled
        | UnlockEvent::OldStoreGoneConfirmed
        | UnlockEvent::RaiseStarted
        | UnlockEvent::Answered(_)
        | UnlockEvent::FoundUnfinished(..)
        | UnlockEvent::FoundStoppedRestore(_)
        | UnlockEvent::AppOpened(_) => Err(Refusal::Unexpected),
    }
}

/// The state of a key store that is not the one of the set-up. `old_store_gone`
/// is what the person confirmed, and only the confirm says it.
const fn another_store(old_store_gone: bool) -> UnlockState {
    UnlockState::AnotherKeyStore { old_store_gone }
}

/// The session once an unlock opened the account `number`, with no node yet.
/// From here the flow shows `tier`, the level the opened account names, and not
/// the one read before the password.
fn opened_session(session: &Session, number: AccountNumber, tier: Tier) -> Session {
    let mut opened = session.unlocked();
    opened.tier = Some(tier);
    opened.account_number = Some(number);
    opened.node = None;
    opened
}

/// `true` when the state offers "Restore from seed": every state but the
/// ones that wait for the backend, the open question about the old key store,
/// the ones after the account opened and the refusal of this operating system,
/// where no folder helps.
#[must_use]
pub const fn offers_restore(state: UnlockState) -> bool {
    match state {
        UnlockState::Form { .. }
        | UnlockState::FormAfterSend
        | UnlockState::FormTryAnyway { .. }
        | UnlockState::MemoryShort { .. }
        | UnlockState::AllocFailed
        | UnlockState::KeyStoreTemporary
        | UnlockState::AnotherKeyStore { .. }
        | UnlockState::KeyStoreAdapterFault
        | UnlockState::KeyOfAnotherBuild
        | UnlockState::KeyLost
        | UnlockState::Damaged
        | UnlockState::OpenElsewhere
        | UnlockState::NotOpened(_) => true,
        UnlockState::AskingOldStoreGone
        | UnlockState::TargetRefused
        | UnlockState::Unlocking
        | UnlockState::UnlockingAnyway
        | UnlockState::Improving
        | UnlockState::ImprovingAnyway
        | UnlockState::Opening
        | UnlockState::HandOverFailed(_)
        | UnlockState::Opened
        | UnlockState::NotRead(_)
        | UnlockState::ReadingAgain(_)
        | UnlockState::OpeningToRead
        | UnlockState::OpenedToRead => false,
    }
}
