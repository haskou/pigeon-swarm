// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a restore that can never be finished: the question, the run
//! and its end.
//!
//! | State | Comes from | The person can |
//! |---|---|---|
//! | `Checking` | "Yes, this is my account" of a restore the person wants to delete | nothing: no node is asked |
//! | `Asking` | the backend says that the restore can be given up; a password that was not confirmed | keep it; type the password and delete it |
//! | `Running` | a typed password | nothing |
//! | `Ended` | the deletion did not take everything | go on, or try again and close the app |
//!
//! Rules of this file:
//!
//! - Nothing is deleted without the question, and the question comes from the
//!   answer of the backend alone. A node that shows no list, or hides that this
//!   device was removed, gives no such answer.
//! - "Keep it" drops the account that was found and changes nothing.
//! - A restore that was finished instead opens as after any other restore, and
//!   the last screen says that nothing was deleted.
//! - After a deletion that took everything the seed is typed for a new restore,
//!   in the same folder. After any other the folder is read again.

use super::attempt::ended;
use super::{Restore, RestoreEvent, refused_while_busy, to, to_the_field};
use crate::model::first_run::{
    Effect, Existing, Next, Refusal, SeedHistory, Session, Setup, Stage, Step, Welcome,
};
use crate::model::removed::Question;
use crate::model::removed::deletion::{Answer, DeletionEvent, offers_continue};
use crate::port::deletion::{DeletionEnd, DeletionRefusal};
use crate::port::first_run::{GiveUp, GiveUpCause, GiveUpFault, LeftBehind, RestoreFault, Tier};

/// Where the way out of a restore stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GivingUp {
    /// The backend is asked whether the restore can be given up.
    Checking,
    /// The question is open.
    Asking {
        /// What it says.
        why: GiveUp,
        /// The question itself.
        question: Question,
    },
    /// The restore is given up.
    Running {
        /// What the question said.
        why: GiveUp,
        /// The number of the try.
        attempt: u32,
    },
    /// The deletion ended, and not with everything gone.
    Ended(DeletionEnd),
}

impl GivingUp {
    /// The question as it opens, for `why`.
    pub(super) const fn opened(why: GiveUp) -> Self {
        Self::Asking {
            why,
            question: Question::opened(),
        }
    }
}

/// The fault whose screen offers the way out for `cause`.
#[must_use]
pub const fn fault_of(cause: GiveUpCause) -> RestoreFault {
    match cause {
        GiveUpCause::DeviceRemoved => RestoreFault::DeviceRemoved,
        GiveUpCause::Stuck => RestoreFault::Stuck,
    }
}

/// To the seed, which finds the account of the restore that is given up for
/// `cause`: the backend used up the one it held.
pub(super) fn the_seed_first(cause: GiveUpCause, session: &Session) -> Next {
    to_the_field(&session.leading_to(Setup::GivingUp(cause)))
}

/// The backend is asked whether the restore can be given up for `cause`.
pub(super) fn checking(cause: GiveUpCause, session: &Session) -> Next {
    to(Restore::GiveUp(GivingUp::Checking), session).then(Effect::AskToGiveUp(cause))
}

/// To the screen that offers the way out for `cause`: the restore is kept.
pub(super) fn kept(cause: GiveUpCause, session: &Session) -> Next {
    to(
        Restore::Failed {
            fault: fault_of(cause),
            left: LeftBehind::Kept,
        },
        &session.leading_to(Setup::StoppedRestore),
    )
}

/// The events on the way out.
pub(super) fn on(state: GivingUp, session: &Session, event: RestoreEvent) -> Step {
    match state {
        GivingUp::Checking => {
            let RestoreEvent::Ended(answer) = event else {
                return Err(refused_while_busy(&event));
            };
            Ok(ended(answer, session))
        }
        GivingUp::Asking { why, question } => {
            let RestoreEvent::GiveUp(event) = event else {
                return Err(Refusal::Unexpected);
            };
            asking(why, question, session, event)
        }
        GivingUp::Running { why, attempt } => {
            let RestoreEvent::GaveUp(answer) = event else {
                return Err(refused_while_busy(&event));
            };
            Ok(match answer {
                Ok(end) => ended(Ok(end), session),
                Err(GiveUpFault::Failed(failure)) => ended(Err(failure), session),
                Err(GiveUpFault::Refused(fault)) => {
                    let question = Question::again(attempt, DeletionRefusal::Password(fault));
                    to(Restore::GiveUp(GivingUp::Asking { why, question }), session)
                }
                Err(GiveUpFault::Ended(end)) => {
                    let mut after = session.after_stop(SeedHistory::First);
                    after.tier = level_after(end, session.tier());
                    to(Restore::GiveUp(GivingUp::Ended(end)), &after)
                }
            })
        }
        GivingUp::Ended(end) => {
            let RestoreEvent::GiveUp(event) = event else {
                return Err(Refusal::Unexpected);
            };
            after_the_end(end, session, event)
        }
    }
}

/// The question `question` is open.
fn asking(why: GiveUp, question: Question, session: &Session, event: DeletionEvent) -> Step {
    match question.on(event) {
        Answer::Open(question) => Ok(to(
            Restore::GiveUp(GivingUp::Asking { why, question }),
            session,
        )),
        Answer::Keep => Ok(kept(why.cause, session).then(Effect::DiscardRestoreSeed)),
        Answer::Delete => {
            let running = GivingUp::Running {
                why,
                attempt: question.attempt,
            };
            Ok(to(
                Restore::GiveUp(running),
                &session.leading_to(Setup::GivingUp(why.cause)),
            )
            .then(Effect::GiveUp))
        }
        Answer::TooEarly => Err(Refusal::Busy),
        Answer::Not => Err(Refusal::Unexpected),
    }
}

/// The level of what the end `end` left, when `held` was the one before. A
/// profile that may still be there keeps it, and a level that nobody named is
/// one that is not known.
fn level_after(end: DeletionEnd, held: Option<Tier>) -> Option<Tier> {
    match end {
        DeletionEnd::Left(_) => None,
        DeletionEnd::KeyStoreAway | DeletionEnd::NotStarted | DeletionEnd::NotFinished => {
            Some(held.unwrap_or(Tier::Unrecognised))
        }
    }
}

/// The end `end` is on screen. What is on this device now says the folder.
fn after_the_end(end: DeletionEnd, session: &Session, event: DeletionEvent) -> Step {
    let goes_on = offers_continue(end);
    match event {
        DeletionEvent::ContinuePressed if goes_on => {
            Ok(Next::to(Stage::ExistingAccount(Existing::Looking), session)
                .then(Effect::CheckFolder))
        }
        DeletionEvent::AgainPressed if !goes_on => {
            // The folder says what is there now, so the level of before is dropped.
            let session = session.after_stop(SeedHistory::First);
            Ok(Next::to(Stage::Welcome(Welcome::Opening), &session).then(Effect::CheckStart))
        }
        DeletionEvent::ClosePressed if !goes_on => {
            Ok(to(Restore::GiveUp(GivingUp::Ended(end)), session).then(Effect::CloseApp))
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
