// SPDX-License-Identifier: AGPL-3.0-only
//! Restore from your recovery seed: the typed seed is read on this computer,
//! the one node the person chose is asked for its account, and the account the
//! person confirms is restored on this device.
//!
//! The typed seed never comes here. The submit handler reads the field into a
//! wiping type and this model learns only that the form was sent. The backend
//! keeps the parsed seed until the restore uses it up or the person goes back.
//!
//! The states, what leads to each and what leaves it:
//!
//! | State | Comes from | The person can |
//! |---|---|---|
//! | `Stopped` | an unlock found a restore that stopped half way | go on to its node |
//! | `Form` | the password was taken; the node of a stopped restore; one step back; a refused seed, with why; a stopped restore that was removed, with why | type and continue; show or hide; go one step back |
//! | `Reading` | the form was sent | nothing: it takes milliseconds |
//! | `Looking` | the seed was read; "Try again"; another node was accepted | nothing: the request has a time limit |
//! | `Found` | the node has the account | go back; say yes |
//! | `NoAccount` | the node has none for this seed | check the seed; choose another node |
//! | `NodeProblem` | the node gave no answer about it | try again; choose another node; go back |
//! | `Restoring` | "Yes, this is my account" | nothing: the backend ends it or says why not |
//! | `Failed` | the restore did not end, with why and what is left; "Keep it" | nothing left: type the seed again or go back; kept: finish it, or give it up where it can never end |
//! | `GiveUp` | the restore can never end, and its account was found again | keep it or delete it ([`give_up`]) |
//! | `OpeningSession` | the account library said that the account is restored | nothing |
//! | `SessionFailed` | the restored account did not open | try again |
//! | `NewFolder` | "Restore" where the folder holds account data | go back; nothing starts here ([`new_folder`]) |
//!
//! Every way back to the field drops the held seed. "Choose another node" keeps
//! it, and the accepted node is asked for the same account. A node that is not
//! the one the person accepted is never asked.
//!
//! What follows "Yes, this is my account" is in [`attempt`], and the way out of
//! a restore that can never be finished in [`give_up`].

use super::{Effect, Next, NodeStep, Refusal, Session, Setup, Stage, Step, protect};
use crate::model::removed::deletion::DeletionEvent;
use crate::port::first_run::{
    AccountNumber, FindFault, GiveUpFault, Lookup, RemovedBecause, RestoreEnd, RestoreFailure,
    RestoreFault, RestoreLeft, SavedNode, SeedProblem, SessionFault,
};

pub mod attempt;
pub mod give_up;
pub mod new_folder;

use give_up::GivingUp;
use new_folder::CameFrom;

/// The restore step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restore {
    /// A restore stopped half way in this folder: the seed is needed again.
    Stopped {
        /// The first node of the settings file, a start value of the field.
        listed: Option<SavedNode>,
    },
    /// The person types the seed.
    Form(SeedForm),
    /// The backend reads the seed. No node is asked.
    Reading,
    /// The node is asked for the account of this number.
    Looking {
        /// The account number of the seed.
        number: AccountNumber,
    },
    /// The node has the account.
    Found {
        /// The account number of the seed.
        number: AccountNumber,
    },
    /// The node has no account for the seed.
    NoAccount {
        /// The account number of the seed.
        number: AccountNumber,
    },
    /// The node gave no answer about the account.
    NodeProblem {
        /// The account number of the seed.
        number: AccountNumber,
        /// Why.
        fault: FindFault,
    },
    /// The backend adds this device to the account.
    Restoring,
    /// The restore did not end.
    Failed {
        /// Why.
        fault: RestoreFault,
        /// What is left on this computer, read from the folder.
        left: RestoreLeft,
    },
    /// The restore in the folder can never be finished: the way out of it.
    GiveUp(GivingUp),
    /// The account is restored; the backend opens it.
    OpeningSession,
    /// The account is restored and did not open.
    SessionFailed(SessionFault),
    /// This folder holds account data: how to restore in a new one.
    NewFolder {
        /// The screen that "Back" returns to.
        from: CameFrom,
    },
}

/// The form of the typed seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedForm {
    /// Why the last submitted seed was not taken.
    pub problem: Option<SeedProblem>,
    /// Why the restore that had stopped in this folder is gone, until a seed is
    /// sent.
    pub removed: Option<RemovedBecause>,
    /// The field shows its text.
    pub revealed: bool,
}

impl SeedForm {
    /// The form as the person first sees it: an empty, masked field.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            problem: None,
            removed: None,
            revealed: false,
        }
    }

    /// The form after a restore that had stopped was removed.
    const fn after_the_removal(because: RemovedBecause) -> Self {
        Self {
            problem: None,
            removed: Some(because),
            revealed: false,
        }
    }

    /// The form with `problem` under its field, which is empty and masked.
    const fn refused(problem: SeedProblem) -> Self {
        Self {
            problem: Some(problem),
            removed: None,
            revealed: false,
        }
    }
}

/// What can happen on the restore step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreEvent {
    /// "Continue": the field was read and its text goes to the backend.
    Submitted,
    /// "Show" or "Hide" of the field.
    RevealToggled,
    /// The backend read the seed: its account number, or why not.
    SeedRead(Result<AccountNumber, SeedProblem>),
    /// The node answered, or did not.
    Looked(Result<Lookup, FindFault>),
    /// One step back: "Back", "No, go back" and "Check the seed".
    BackPressed,
    /// "Yes, this is my account".
    ConfirmPressed,
    /// "Try again", at the same node.
    TryAgainPressed,
    /// "Choose another node".
    AnotherNodePressed,
    /// The restore ended, or failed.
    Ended(Result<RestoreEnd, RestoreFailure>),
    /// The backend opened the restored account, or could not.
    SessionOpened(Result<AccountNumber, SessionFault>),
    /// "Finish the restore".
    FinishPressed,
    /// "Type the seed again".
    TypeAgainPressed,
    /// "Back to the start", where no seed can help.
    BackToStartPressed,
    /// "Restore from seed", of a restore that may never end.
    NewFolderPressed,
    /// A press on the way out of a restore that can never be finished: its offer,
    /// its question or its end. The answer of the backend is
    /// [`RestoreEvent::GaveUp`].
    GiveUp(DeletionEvent),
    /// The restore was given up, or not.
    GaveUp(Result<RestoreEnd, GiveUpFault>),
}

impl RestoreEvent {
    /// `true` for the submit of a form with a secret field: the seed, or the
    /// password of the question.
    pub(super) const fn submits_the_form(&self) -> bool {
        match self {
            Self::Submitted | Self::GiveUp(DeletionEvent::Confirmed { .. }) => true,
            Self::RevealToggled
            | Self::SeedRead(_)
            | Self::Looked(_)
            | Self::BackPressed
            | Self::ConfirmPressed
            | Self::TryAgainPressed
            | Self::AnotherNodePressed
            | Self::Ended(_)
            | Self::SessionOpened(_)
            | Self::FinishPressed
            | Self::TypeAgainPressed
            | Self::BackToStartPressed
            | Self::NewFolderPressed
            | Self::GiveUp(_)
            | Self::GaveUp(_) => false,
        }
    }

    /// `true` for a press of the person, `false` for an answer of the backend.
    const fn is_a_press(&self) -> bool {
        match self {
            Self::SeedRead(_)
            | Self::Looked(_)
            | Self::Ended(_)
            | Self::SessionOpened(_)
            | Self::GaveUp(_) => false,
            Self::Submitted
            | Self::RevealToggled
            | Self::BackPressed
            | Self::ConfirmPressed
            | Self::TryAgainPressed
            | Self::AnotherNodePressed
            | Self::FinishPressed
            | Self::TypeAgainPressed
            | Self::BackToStartPressed
            | Self::NewFolderPressed
            | Self::GiveUp(_) => true,
        }
    }
}

/// The restore events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: RestoreEvent) -> Step {
    match stage {
        Stage::Restore(restore) => on(restore, session, event),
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
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on(state: &Restore, session: &Session, event: RestoreEvent) -> Step {
    match state {
        Restore::Form(form) => on_form(form, session, &event),
        Restore::Reading => {
            let RestoreEvent::SeedRead(answer) = event else {
                return Err(refused_while_busy(&event));
            };
            Ok(match answer {
                Ok(number) => looking(number, session),
                Err(problem) => to(Restore::Form(SeedForm::refused(problem)), session),
            })
        }
        Restore::Looking { number } => {
            let RestoreEvent::Looked(answer) = event else {
                return Err(refused_while_busy(&event));
            };
            Ok(to(looked(number.clone(), answer), session))
        }
        Restore::Found { .. } => match event {
            RestoreEvent::BackPressed => Ok(back_to_the_field(session)),
            RestoreEvent::ConfirmPressed => Ok(match session.setup() {
                Setup::GivingUp(cause) => give_up::checking(cause, session),
                Setup::NewAccount | Setup::Restore | Setup::StoppedRestore => {
                    to(Restore::Restoring, session).then(Effect::Restore)
                }
            }),
            RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::SeedRead(_)
            | RestoreEvent::Looked(_)
            | RestoreEvent::TryAgainPressed
            | RestoreEvent::AnotherNodePressed
            | RestoreEvent::Ended(_)
            | RestoreEvent::SessionOpened(_)
            | RestoreEvent::FinishPressed
            | RestoreEvent::TypeAgainPressed
            | RestoreEvent::BackToStartPressed
            | RestoreEvent::NewFolderPressed
            | RestoreEvent::GiveUp(_)
            | RestoreEvent::GaveUp(_) => Err(Refusal::Unexpected),
        },
        Restore::NoAccount { number } => match event {
            RestoreEvent::BackPressed => Ok(back_to_the_field(session)),
            RestoreEvent::AnotherNodePressed => Ok(another_node(number.clone(), session)),
            RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::SeedRead(_)
            | RestoreEvent::Looked(_)
            | RestoreEvent::ConfirmPressed
            | RestoreEvent::TryAgainPressed
            | RestoreEvent::Ended(_)
            | RestoreEvent::SessionOpened(_)
            | RestoreEvent::FinishPressed
            | RestoreEvent::TypeAgainPressed
            | RestoreEvent::BackToStartPressed
            | RestoreEvent::NewFolderPressed
            | RestoreEvent::GiveUp(_)
            | RestoreEvent::GaveUp(_) => Err(Refusal::Unexpected),
        },
        Restore::NodeProblem { number, .. } => match event {
            RestoreEvent::BackPressed => Ok(back_to_the_field(session)),
            RestoreEvent::AnotherNodePressed => Ok(another_node(number.clone(), session)),
            RestoreEvent::TryAgainPressed => Ok(looking(number.clone(), session)),
            RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::SeedRead(_)
            | RestoreEvent::Looked(_)
            | RestoreEvent::ConfirmPressed
            | RestoreEvent::Ended(_)
            | RestoreEvent::SessionOpened(_)
            | RestoreEvent::FinishPressed
            | RestoreEvent::TypeAgainPressed
            | RestoreEvent::BackToStartPressed
            | RestoreEvent::NewFolderPressed
            | RestoreEvent::GiveUp(_)
            | RestoreEvent::GaveUp(_) => Err(Refusal::Unexpected),
        },
        Restore::NewFolder { from } => new_folder::on(from, session, &event),
        Restore::GiveUp(state) => give_up::on(*state, session, event),
        Restore::Stopped { .. }
        | Restore::Restoring
        | Restore::Failed { .. }
        | Restore::OpeningSession
        | Restore::SessionFailed(_) => attempt::on(state, session, event),
    }
}

fn on_form(form: &SeedForm, session: &Session, event: &RestoreEvent) -> Step {
    match event {
        RestoreEvent::Submitted => Ok(to(Restore::Reading, session).then(Effect::ReadSeed)),
        RestoreEvent::RevealToggled => Ok(to(
            Restore::Form(SeedForm {
                problem: form.problem.clone(),
                removed: form.removed,
                revealed: !form.revealed,
            }),
            session,
        )),
        RestoreEvent::BackPressed => Ok(match session.setup() {
            Setup::NewAccount | Setup::Restore => protect::typed_again(session),
            Setup::StoppedRestore => Next::to(Stage::Node(NodeStep::for_session(session)), session),
            Setup::GivingUp(cause) => give_up::kept(cause, session),
        }),
        RestoreEvent::SeedRead(_)
        | RestoreEvent::Looked(_)
        | RestoreEvent::ConfirmPressed
        | RestoreEvent::TryAgainPressed
        | RestoreEvent::AnotherNodePressed
        | RestoreEvent::Ended(_)
        | RestoreEvent::SessionOpened(_)
        | RestoreEvent::FinishPressed
        | RestoreEvent::TypeAgainPressed
        | RestoreEvent::BackToStartPressed
        | RestoreEvent::NewFolderPressed
        | RestoreEvent::GiveUp(_)
        | RestoreEvent::GaveUp(_) => Err(Refusal::Unexpected),
    }
}

/// Why an event is refused while the backend works.
const fn refused_while_busy(event: &RestoreEvent) -> Refusal {
    if event.is_a_press() {
        Refusal::Busy
    } else {
        Refusal::Unexpected
    }
}

/// To the state `restore`, with the session as it is.
fn to(restore: Restore, session: &Session) -> Next {
    Next::to(Stage::Restore(restore), session)
}

/// The accepted node is asked for the account `number`. The node step comes
/// first, so there is one; without it the person is asked for it.
pub(super) fn looking(number: AccountNumber, session: &Session) -> Next {
    match session.node().cloned() {
        Some(node) => to(Restore::Looking { number }, session)
            .then(Effect::FindAccount(node, session.lower_tier())),
        None => another_node(number, session),
    }
}

/// What the answer of the node about the account `number` leads to.
fn looked(number: AccountNumber, answer: Result<Lookup, FindFault>) -> Restore {
    match answer {
        Ok(Lookup::Found) => Restore::Found { number },
        Ok(Lookup::NoAccount) => Restore::NoAccount { number },
        Err(fault) => Restore::NodeProblem { number, fault },
    }
}

/// Back to the empty field: the held seed is dropped.
pub(super) fn back_to_the_field(session: &Session) -> Next {
    to_the_field(session).then(Effect::DiscardRestoreSeed)
}

/// To the empty field. No seed is held.
pub(super) fn to_the_field(session: &Session) -> Next {
    to(Restore::Form(SeedForm::empty()), session)
}

/// To the node step for another node. The seed stays held.
fn another_node(number: AccountNumber, session: &Session) -> Next {
    Next::to(
        Stage::Node(NodeStep::for_the_restore_elsewhere(number)),
        session,
    )
}
