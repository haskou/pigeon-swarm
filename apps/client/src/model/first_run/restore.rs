// SPDX-License-Identifier: AGPL-3.0-only
//! Restore from your recovery seed: the typed seed is read on this computer,
//! and the one node the person chose is asked for its account.
//!
//! The typed seed never comes here. The submit handler reads the field into a
//! wiping type and this model learns only that the form was sent. The backend
//! keeps the parsed seed until the account is found or the person goes back.
//!
//! The states, what leads to each and what leaves it:
//!
//! | State | Comes from | The person can |
//! |---|---|---|
//! | `Form` | the password was taken; one step back; a refused seed, with why | type and continue; show or hide; go back to the password |
//! | `Reading` | the form was sent | nothing: it takes milliseconds |
//! | `Looking` | the seed was read; "Try again"; another node was accepted | nothing: the request has a time limit |
//! | `Found` | the node has the account | go back; say yes (not built) |
//! | `NoAccount` | the node has none for this seed | check the seed; choose another node |
//! | `NodeProblem` | the node gave no answer about it | try again; choose another node; go back |
//!
//! Every way back to the field drops the held seed. "Choose another node" keeps
//! it, and the accepted node is asked for the same account. A node that is not
//! the one the person accepted is never asked.

use super::{Effect, Next, NodeStep, Refusal, Session, Stage, Step, protect, strings};
use crate::port::first_run::{AccountNumber, FindFault, Lookup, SeedProblem};

/// The restore step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restore {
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
}

/// The form of the typed seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedForm {
    /// Why the last submitted seed was not taken.
    pub problem: Option<SeedProblem>,
    /// The field shows its text.
    pub revealed: bool,
}

impl SeedForm {
    /// The form as the person first sees it: an empty, masked field.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            problem: None,
            revealed: false,
        }
    }

    /// The form with `problem` under its field, which is empty and masked.
    const fn refused(problem: SeedProblem) -> Self {
        Self {
            problem: Some(problem),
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
}

impl RestoreEvent {
    /// `true` for the submit of the seed form.
    pub(super) const fn submits_the_form(&self) -> bool {
        match self {
            Self::Submitted => true,
            Self::RevealToggled
            | Self::SeedRead(_)
            | Self::Looked(_)
            | Self::BackPressed
            | Self::ConfirmPressed
            | Self::TryAgainPressed
            | Self::AnotherNodePressed => false,
        }
    }

    /// `true` for a press of the person, `false` for an answer of the backend.
    const fn is_a_press(&self) -> bool {
        match self {
            Self::SeedRead(_) | Self::Looked(_) => false,
            Self::Submitted
            | Self::RevealToggled
            | Self::BackPressed
            | Self::ConfirmPressed
            | Self::TryAgainPressed
            | Self::AnotherNodePressed => true,
        }
    }
}

/// The restore events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: RestoreEvent) -> Step {
    match stage {
        Stage::Restore(restore) => on(restore, session, event),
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
        | Stage::Ready(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on(state: &Restore, session: &Session, event: RestoreEvent) -> Step {
    match state {
        Restore::Form(form) => on_form(form, session, &event),
        Restore::Reading => match event {
            RestoreEvent::SeedRead(Ok(number)) => Ok(looking(number, session)),
            RestoreEvent::SeedRead(Err(problem)) => {
                Ok(to(Restore::Form(SeedForm::refused(problem)), session))
            }
            event @ (RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::Looked(_)
            | RestoreEvent::BackPressed
            | RestoreEvent::ConfirmPressed
            | RestoreEvent::TryAgainPressed
            | RestoreEvent::AnotherNodePressed) => Err(refused_while_busy(&event)),
        },
        Restore::Looking { number } => match event {
            RestoreEvent::Looked(answer) => Ok(to(looked(number.clone(), answer), session)),
            event @ (RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::SeedRead(_)
            | RestoreEvent::BackPressed
            | RestoreEvent::ConfirmPressed
            | RestoreEvent::TryAgainPressed
            | RestoreEvent::AnotherNodePressed) => Err(refused_while_busy(&event)),
        },
        Restore::Found { .. } => match event {
            RestoreEvent::BackPressed => Ok(back_to_the_field(session)),
            // Not built yet: make the profile of the account that was found.
            RestoreEvent::ConfirmPressed => Err(Refusal::NotBuilt(strings::RESTORE_FROM_SEED)),
            RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::SeedRead(_)
            | RestoreEvent::Looked(_)
            | RestoreEvent::TryAgainPressed
            | RestoreEvent::AnotherNodePressed => Err(Refusal::Unexpected),
        },
        Restore::NoAccount { number } => match event {
            RestoreEvent::BackPressed => Ok(back_to_the_field(session)),
            RestoreEvent::AnotherNodePressed => Ok(another_node(number.clone(), session)),
            RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::SeedRead(_)
            | RestoreEvent::Looked(_)
            | RestoreEvent::ConfirmPressed
            | RestoreEvent::TryAgainPressed => Err(Refusal::Unexpected),
        },
        Restore::NodeProblem { number, .. } => match event {
            RestoreEvent::BackPressed => Ok(back_to_the_field(session)),
            RestoreEvent::AnotherNodePressed => Ok(another_node(number.clone(), session)),
            RestoreEvent::TryAgainPressed => Ok(looking(number.clone(), session)),
            RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::SeedRead(_)
            | RestoreEvent::Looked(_)
            | RestoreEvent::ConfirmPressed => Err(Refusal::Unexpected),
        },
    }
}

fn on_form(form: &SeedForm, session: &Session, event: &RestoreEvent) -> Step {
    match event {
        RestoreEvent::Submitted => Ok(to(Restore::Reading, session).then(Effect::ReadSeed)),
        RestoreEvent::RevealToggled => Ok(to(
            Restore::Form(SeedForm {
                problem: form.problem.clone(),
                revealed: !form.revealed,
            }),
            session,
        )),
        RestoreEvent::BackPressed => Ok(protect::typed_again(session)),
        RestoreEvent::SeedRead(_)
        | RestoreEvent::Looked(_)
        | RestoreEvent::ConfirmPressed
        | RestoreEvent::TryAgainPressed
        | RestoreEvent::AnotherNodePressed => Err(Refusal::Unexpected),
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
    to(Restore::Form(SeedForm::empty()), session).then(Effect::DiscardRestoreSeed)
}

/// To the node step for another node. The seed stays held.
fn another_node(number: AccountNumber, session: &Session) -> Next {
    Next::to(
        Stage::Node(NodeStep::for_the_restore_elsewhere(number)),
        session,
    )
}
