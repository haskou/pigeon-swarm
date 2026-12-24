// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of the account data on a removed device: the question, the run
//! and its end.
//!
//! | State | Event | Next |
//! |---|---|---|
//! | none, on the notice | the offer | the question, which waits |
//! | question | "Keep it" | none |
//! | question, ready | a typed password | the run |
//! | run | a refusal | the question, with the refusal |
//! | run | done | nothing is held; the first screen |
//! | run | another end | nothing is held but the end |
//! | end | its way on | nothing is held; the folder is read again |
//!
//! No other event changes it. No press of another control is taken from the
//! question on, and after the run no answer of an earlier read either, so
//! nothing of a deleted account comes back.

use super::{Page, Removed, RemovedEffect, Step};
use crate::model::shell::Refusal;
use crate::port::deletion::{DeletionEnd, DeletionFault, DeletionRefusal};
use crate::port::first_run::UnlockFault;

/// Where the deletion stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletion {
    /// Nobody asked for it.
    Idle,
    /// The question is open.
    Asking(Question),
    /// It runs, as the try with this number.
    Running(u32),
    /// It ended, and not with everything gone. The account is closed.
    Ended(DeletionEnd),
}

impl Deletion {
    /// The open question.
    #[must_use]
    pub const fn question(self) -> Option<Question> {
        match self {
            Self::Asking(question) => Some(question),
            Self::Idle | Self::Running(_) | Self::Ended(_) => None,
        }
    }
}

/// The question before the deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Question {
    /// It has just opened: no button takes a press yet.
    pub waiting: bool,
    /// The typed password is shown.
    pub revealed: bool,
    /// Why the last try deleted nothing.
    pub refused: Option<DeletionRefusal>,
    /// The number of the try. The question is drawn anew at each one, so its
    /// field is empty and "Keep it" has the focus, also when the answer comes
    /// before the page of the run was drawn.
    pub attempt: u32,
}

/// What can happen to the deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletionEvent {
    /// "Delete the account data" on the notice, which opens the question.
    OfferPressed,
    /// The question stood long enough to be read.
    WaitOver,
    /// "Keep it", the close button, the backdrop or Escape. It is taken during
    /// the wait too: it changes nothing.
    KeepPressed,
    /// Show or Hide of the password.
    RevealPressed,
    /// "Delete the account data" in the question. The password goes beside the
    /// effect; the event says only whether there is one.
    Confirmed {
        /// Something was typed.
        typed: bool,
    },
    /// The answer of the deletion.
    Answered(Result<(), DeletionFault>),
    /// "Continue" after an end.
    ContinuePressed,
    /// "Try again" after an end: the folder is read again, and what it holds
    /// says what can be done.
    AgainPressed,
    /// "Close Pigeon Swarm" after an end.
    ClosePressed,
}

/// Whether the app goes on after `end`. A deletion that did not finish has no
/// such way, for the account may open no more: it can be tried again, or the
/// app closes. After any other end a try would only read the folder.
#[must_use]
pub const fn offers_continue(end: DeletionEnd) -> bool {
    match end {
        DeletionEnd::KeyStoreAway | DeletionEnd::NotStarted | DeletionEnd::Left(_) => true,
        DeletionEnd::NotFinished => false,
    }
}

impl Removed {
    /// This state with the deletion at `deletion`.
    fn deletion_at(&self, deletion: Deletion) -> Self {
        Self {
            deletion,
            ..self.clone()
        }
    }

    /// The next state for an event of the deletion.
    pub(super) fn on_deletion(&self, event: DeletionEvent) -> Step {
        match self.deletion {
            Deletion::Idle => self.idle(event),
            Deletion::Asking(question) => self.asking(question, event),
            Deletion::Running(attempt) => self.running(attempt, event),
            Deletion::Ended(end) => self.ended(end, event),
        }
    }

    /// Before the question: only the offer, on the page that has it.
    fn idle(&self, event: DeletionEvent) -> Step {
        match event {
            DeletionEvent::OfferPressed if self.page == Page::Notice => Ok((
                self.deletion_at(Deletion::Asking(Question::opened())),
                RemovedEffect::None,
            )),
            DeletionEvent::OfferPressed
            | DeletionEvent::WaitOver
            | DeletionEvent::KeepPressed
            | DeletionEvent::RevealPressed
            | DeletionEvent::Confirmed { .. }
            | DeletionEvent::Answered(_)
            | DeletionEvent::ContinuePressed
            | DeletionEvent::AgainPressed
            | DeletionEvent::ClosePressed => Err(Refusal::Unexpected),
        }
    }

    /// The question `question` is open.
    fn asking(&self, question: Question, event: DeletionEvent) -> Step {
        let (next, effect) = match question.on(event) {
            Answer::Open(question) => (Deletion::Asking(question), RemovedEffect::None),
            Answer::Keep => (Deletion::Idle, RemovedEffect::None),
            Answer::Delete => (
                Deletion::Running(question.attempt),
                RemovedEffect::DeleteProfile,
            ),
            Answer::TooEarly => return Err(Refusal::Busy),
            Answer::Not => return Err(Refusal::Unexpected),
        };
        Ok((self.deletion_at(next), effect))
    }

    /// The try `attempt` runs: only its answer is taken.
    fn running(&self, attempt: u32, event: DeletionEvent) -> Step {
        match event {
            DeletionEvent::Answered(Ok(())) => Ok((Self::new(), RemovedEffect::ReturnToStart)),
            DeletionEvent::Answered(Err(DeletionFault::Refused(refusal))) => Ok((
                self.deletion_at(Deletion::Asking(Question::again(attempt, refusal))),
                RemovedEffect::None,
            )),
            DeletionEvent::Answered(Err(DeletionFault::Ended(end))) => Ok((
                Self::new().deletion_at(Deletion::Ended(end)),
                RemovedEffect::AccountClosed,
            )),
            DeletionEvent::OfferPressed
            | DeletionEvent::WaitOver
            | DeletionEvent::KeepPressed
            | DeletionEvent::RevealPressed
            | DeletionEvent::Confirmed { .. }
            | DeletionEvent::ContinuePressed
            | DeletionEvent::AgainPressed
            | DeletionEvent::ClosePressed => Err(Refusal::Busy),
        }
    }

    /// The account is closed and `end` is on screen: only its ways on are taken.
    fn ended(&self, end: DeletionEnd, event: DeletionEvent) -> Step {
        match event {
            DeletionEvent::ContinuePressed if offers_continue(end) => {
                Ok((Self::new(), RemovedEffect::ReadFolderAgain))
            }
            DeletionEvent::AgainPressed if !offers_continue(end) => {
                Ok((Self::new(), RemovedEffect::ReadFolderAgain))
            }
            DeletionEvent::ClosePressed if !offers_continue(end) => {
                Ok((self.clone(), RemovedEffect::CloseApp))
            }
            DeletionEvent::OfferPressed
            | DeletionEvent::WaitOver
            | DeletionEvent::KeepPressed
            | DeletionEvent::RevealPressed
            | DeletionEvent::Confirmed { .. }
            | DeletionEvent::Answered(_)
            | DeletionEvent::ContinuePressed
            | DeletionEvent::AgainPressed
            | DeletionEvent::ClosePressed => Err(Refusal::Unexpected),
        }
    }
}

/// What an event does to an open question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// It stays open, as this.
    Open(Question),
    /// The person keeps the data.
    Keep,
    /// The person typed a password and deletes.
    Delete,
    /// The question has not stood long enough for the answer that deletes.
    TooEarly,
    /// The event is no answer to it.
    Not,
}

impl Question {
    /// The question as it opens.
    #[must_use]
    pub const fn opened() -> Self {
        Self {
            waiting: true,
            revealed: false,
            refused: None,
            attempt: 0,
        }
    }

    /// The question after the try `attempt`, which deleted nothing for `refusal`.
    #[must_use]
    pub const fn again(attempt: u32, refusal: DeletionRefusal) -> Self {
        Self {
            waiting: false,
            revealed: false,
            refused: Some(refusal),
            attempt: attempt.wrapping_add(1),
        }
    }

    /// What `event` does to it. The rule of every question that deletes behind
    /// the password: "Keep it" is taken at any time, the answer that deletes only
    /// after the wait and with something typed.
    #[must_use]
    pub const fn on(self, event: DeletionEvent) -> Answer {
        match event {
            DeletionEvent::KeepPressed => Answer::Keep,
            DeletionEvent::WaitOver => Answer::Open(Self {
                waiting: false,
                ..self
            }),
            DeletionEvent::RevealPressed => Answer::Open(Self {
                revealed: !self.revealed,
                ..self
            }),
            DeletionEvent::Confirmed { .. } if self.waiting => Answer::TooEarly,
            DeletionEvent::Confirmed { typed: true } if self.takes_a_password() => Answer::Delete,
            DeletionEvent::Confirmed { .. }
            | DeletionEvent::OfferPressed
            | DeletionEvent::Answered(_)
            | DeletionEvent::ContinuePressed
            | DeletionEvent::AgainPressed
            | DeletionEvent::ClosePressed => Answer::Not,
        }
    }

    /// Whether another password can help. Without the key of this device none
    /// can be checked, so the question has no field.
    #[must_use]
    pub const fn takes_a_password(self) -> bool {
        !matches!(
            self.refused,
            Some(DeletionRefusal::Password(UnlockFault::KeyLost))
        )
    }
}
