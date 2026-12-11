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
//! - A cause the account library does not tell apart is
//!   [`UnlockState::Unclassified`], never a guess at a class.
//! - An opened account goes to the node step: the library keeps no node, so
//!   the person names it before the app takes the account (owner decision Q7,
//!   option b). The hand-over waits on the gate in [`UnlockState::Opening`].

use super::{Effect, Next, NodeStep, Refusal, Session, Stage, Step, strings, welcome};
use crate::port::first_run::{MemorySize, OpenAppFault, Tier, UnlockFault, UnlockPolicy, Unlocked};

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
    /// The backend opens the account under the typed password.
    Unlocking,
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
    /// The key store of the system answered with something unexpected.
    KeyStoreAdapterFault,
    /// The key that protects the data is no longer on this computer.
    KeyLost,
    /// Another process has this profile open.
    OpenElsewhere,
    /// This build opens no account on this operating system.
    TargetRefused,
    /// The account did not open, for a cause that is not told apart.
    Unclassified,
    /// The account opened, but the app could not take it.
    HandOverFailed,
    /// The app holds the open account.
    Opened,
}

/// Why the last attempt of the form did not open the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// The password or the factor is not the right one.
    WrongPassword,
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
    /// "Try anyway" after a short memory.
    TryAnywayPressed,
    /// "Restore from seed".
    RestorePressed,
    /// "Link with another device".
    LinkPressed,
    /// "Close Pigeon Swarm".
    ClosePressed,
    /// The backend opened the account, or could not.
    Answered(Result<Unlocked, UnlockFault>),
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
            | Self::Answered(_)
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
            UnlockState::Form { .. } | UnlockState::OpenElsewhere | UnlockState::Unclassified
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
        )
    }

    /// `true` once the app holds the open account.
    #[must_use]
    pub const fn is_opened(self) -> bool {
        matches!(self.state, UnlockState::Opened)
    }
}

/// The state that says what an unlock fault means. Every fault the account
/// library does not tell apart, a busy worker and a way not built yet read as
/// one unclassified refusal.
const fn after_fault(fault: UnlockFault) -> UnlockState {
    match fault {
        UnlockFault::WrongPasswordOrFactor => UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
        UnlockFault::MemoryShort { needed, available } => {
            UnlockState::MemoryShort { needed, available }
        }
        UnlockFault::AllocFailed => UnlockState::AllocFailed,
        UnlockFault::KeyStoreTemporary => UnlockState::KeyStoreTemporary,
        UnlockFault::KeyStoreAdapterFault => UnlockState::KeyStoreAdapterFault,
        UnlockFault::KeyLost => UnlockState::KeyLost,
        UnlockFault::OpenElsewhere => UnlockState::OpenElsewhere,
        UnlockFault::TargetRefused => UnlockState::TargetRefused,
        UnlockFault::Busy
        | UnlockFault::NotBuilt
        | UnlockFault::Unclassified
        | UnlockFault::IncompleteCreation => UnlockState::Unclassified,
    }
}

/// The unlock events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: UnlockEvent) -> Step {
    match stage {
        Stage::Unlock(unlock) => on(*unlock, session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_) => Err(Refusal::WrongStage),
    }
}

fn on(unlock: Unlock, session: &Session, event: UnlockEvent) -> Step {
    let to = |state| Next::to(Stage::Unlock(unlock.at(state)), session);
    match event {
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
        UnlockEvent::Answered(answer) if unlock.state == UnlockState::Unlocking => match answer {
            Ok(Unlocked {
                account_number,
                tier,
            }) => {
                // From here the flow shows the level the opened account
                // names, not the one read before the password.
                let mut opened = session.clone();
                opened.tier = Some(tier);
                opened.account_number = Some(account_number);
                opened.node = None;
                Ok(Next::to(
                    Stage::Node(NodeStep::for_opened_account()),
                    &opened,
                ))
            }
            // The folder holds no account: the person starts again from the welcome.
            Err(UnlockFault::IncompleteCreation) => Ok(welcome::interrupted(session)),
            Err(fault) => Ok(to(after_fault(fault))),
        },
        UnlockEvent::AppOpened(answer) if unlock.state == UnlockState::Opening => {
            Ok(to(match answer {
                Ok(()) => UnlockState::Opened,
                Err(OpenAppFault::NotOpen | OpenAppFault::Unclassified) => {
                    UnlockState::HandOverFailed
                }
            }))
        }
        // TODO(PS-1837): "Try anyway", one attempt that runs the derivation
        // with less free memory than it asks for.
        UnlockEvent::TryAnywayPressed
            if matches!(unlock.state, UnlockState::MemoryShort { .. }) =>
        {
            Err(Refusal::NotBuilt(strings::unlock::TRY_ANYWAY.card))
        }
        // TODO(PS-1819): restore the account from its recovery seed.
        UnlockEvent::RestorePressed if offers_restore(unlock.state) => {
            Err(Refusal::NotBuilt(strings::RESTORE_FROM_SEED.card))
        }
        // TODO(PS-053): link this device with another device of the account.
        UnlockEvent::LinkPressed if unlock.state == UnlockState::KeyLost => {
            Err(Refusal::NotBuilt(strings::LINK_DEVICE.card))
        }
        // TODO(PS-1837): close the app from the screen of an unexpected
        // answer of the key store.
        UnlockEvent::ClosePressed if unlock.state == UnlockState::KeyStoreAdapterFault => {
            Err(Refusal::NotBuilt(strings::unlock::CLOSE_APP.card))
        }
        UnlockEvent::RevealToggled
        | UnlockEvent::RetryPressed
        | UnlockEvent::TryAnywayPressed
        | UnlockEvent::RestorePressed
        | UnlockEvent::LinkPressed
        | UnlockEvent::ClosePressed
        | UnlockEvent::Answered(_)
        | UnlockEvent::AppOpened(_) => Err(Refusal::Unexpected),
    }
}

/// `true` when the state offers "Restore from seed": every state but the
/// two that wait for the backend and the ones after the account opened.
#[must_use]
pub const fn offers_restore(state: UnlockState) -> bool {
    match state {
        UnlockState::Form { .. }
        | UnlockState::MemoryShort { .. }
        | UnlockState::AllocFailed
        | UnlockState::KeyStoreTemporary
        | UnlockState::KeyStoreAdapterFault
        | UnlockState::KeyLost
        | UnlockState::OpenElsewhere
        | UnlockState::TargetRefused
        | UnlockState::Unclassified => true,
        UnlockState::Unlocking
        | UnlockState::Opening
        | UnlockState::HandOverFailed
        | UnlockState::Opened => false,
    }
}
