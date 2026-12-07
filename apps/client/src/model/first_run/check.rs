// SPDX-License-Identifier: AGPL-3.0-only
//! Check your notes: one group of the seed is typed back, and what follows a
//! group that did not match.
//!
//! The typed group never comes here. The submit handler reads the field into
//! a wiping type and hands this model its shape only. A malformed answer is
//! not sent for the check, because a wrong answer discards the seed. A matched
//! group is the only way on to the creation of the account.

use super::{Effect, Finishing, Next, Refusal, SeedGate, SeedHistory, Session, Stage, Step, seed};
use crate::port::first_run::{GroupAsked, GroupCheck, SeedFault};
use crate::secret::AnswerShape;

/// The check step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckNotes {
    /// The group the backend asks back. The screen names it; nothing here
    /// computes it.
    pub group: GroupAsked,
    /// The last submit was not four letters or digits. Nothing was checked.
    pub malformed: bool,
    /// The answer field shows its text.
    pub reveal: bool,
}

impl CheckNotes {
    /// The step that asks for `group`, as the person first sees it.
    pub(super) const fn asking(group: GroupAsked) -> Self {
        Self {
            group,
            malformed: false,
            reveal: false,
        }
    }
}

/// What can happen on the check step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckEvent {
    /// "Check": the field was read and its shape judged.
    Submitted(AnswerShape),
    /// The backend checked the typed group.
    Checked(Result<GroupCheck, SeedFault>),
    /// "Start again with a new seed".
    StartAgainPressed,
    /// "Show" or "Hide" of the answer field.
    RevealToggled,
}

impl CheckEvent {
    /// `true` for the submit of the answer form.
    pub(super) const fn submits_the_form(self) -> bool {
        match self {
            Self::Submitted(_) => true,
            Self::Checked(_) | Self::StartAgainPressed | Self::RevealToggled => false,
        }
    }
}

/// The screen after a group that did not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchStep {
    /// The screen says that the seed is discarded.
    Shown,
    /// The question "Stop setting up your account?" is open over it.
    CancelAsked,
}

/// What can happen after a group that did not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchEvent {
    /// "Show a new seed".
    ShowNewSeedPressed,
    /// "Cancel setup".
    CancelPressed,
    /// "Keep going", the close button or the backdrop of the question.
    KeepGoing,
    /// "Stop setup", in the question.
    StopSetup,
}

/// The check events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: CheckEvent) -> Step {
    match stage {
        Stage::CheckNotes(notes) => Ok(on(*notes, session, event)),
        Stage::Welcome(_)
        | Stage::ExistingAccount
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

/// To the gate, which will say that the last seed was discarded.
fn to_the_gate(fault: Option<SeedFault>, session: &Session) -> Next {
    Next::to(Stage::SeedGate(SeedGate::Idle { fault }), session)
        .keeping(session.with_seed_history(SeedHistory::Discarded))
}

fn on(state: CheckNotes, session: &Session, event: CheckEvent) -> Next {
    match event {
        CheckEvent::Submitted(AnswerShape::Malformed) => Next::to(
            Stage::CheckNotes(CheckNotes {
                group: state.group,
                malformed: true,
                reveal: false,
            }),
            session,
        ),
        CheckEvent::Submitted(AnswerShape::FourCharacters) => {
            Next::to(Stage::CheckNotes(CheckNotes::asking(state.group)), session)
                .then(Effect::ConfirmGroup)
        }
        CheckEvent::Checked(Ok(GroupCheck::Matched)) => {
            Next::to(Stage::Finishing(Finishing::Creating), session)
                .then(Effect::CreateProfile(session.lower_tier()))
        }
        CheckEvent::Checked(Ok(GroupCheck::Mismatch)) => {
            Next::to(Stage::Mismatch(MismatchStep::Shown), session)
                .keeping(session.with_seed_history(SeedHistory::Discarded))
        }
        CheckEvent::Checked(Err(fault)) => to_the_gate(Some(fault), session),
        CheckEvent::StartAgainPressed => to_the_gate(None, session).then(Effect::DiscardSeed),
        CheckEvent::RevealToggled => Next::to(
            Stage::CheckNotes(CheckNotes {
                reveal: !state.reveal,
                ..state
            }),
            session,
        ),
    }
}

/// The mismatch events, on the stage the flow is at.
pub(super) fn route_mismatch(stage: &Stage, session: &Session, event: MismatchEvent) -> Step {
    match stage {
        Stage::Mismatch(mismatch) => on_mismatch(*mismatch, session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on_mismatch(state: MismatchStep, session: &Session, event: MismatchEvent) -> Step {
    match (state, event) {
        (MismatchStep::Shown, MismatchEvent::ShowNewSeedPressed) => {
            Ok(Next::to(Stage::SeedGate(SeedGate::idle()), session))
        }
        (MismatchStep::Shown, MismatchEvent::CancelPressed) => Ok(Next::to(
            Stage::Mismatch(MismatchStep::CancelAsked),
            session,
        )),
        (MismatchStep::CancelAsked, MismatchEvent::KeepGoing) => {
            Ok(Next::to(Stage::Mismatch(MismatchStep::Shown), session))
        }
        (MismatchStep::CancelAsked, MismatchEvent::StopSetup) => {
            Ok(seed::stopped(session, SeedHistory::Interrupted))
        }
        (MismatchStep::Shown, MismatchEvent::KeepGoing | MismatchEvent::StopSetup)
        | (
            MismatchStep::CancelAsked,
            MismatchEvent::ShowNewSeedPressed | MismatchEvent::CancelPressed,
        ) => Err(Refusal::Unexpected),
    }
}
