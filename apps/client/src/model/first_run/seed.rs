// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed: the gate before it is shown, and the screen that shows
//! it.
//!
//! The seed text is never here. The gate asks for a reveal; the backend makes
//! a new seed and hands its text to the screen for one display; this model
//! learns only which group will be asked back. Neither stage has a back event,
//! and the only way on from the shown seed is the tick and Continue.

use super::{CheckNotes, Effect, Next, Refusal, SeedHistory, Session, Stage, Step, Welcome};
use crate::port::first_run::{GroupAsked, SeedFault};

/// The gate before the seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedGate {
    /// The gate, with what went wrong on the last try to show a seed.
    Idle {
        /// Why no seed could be shown or checked.
        fault: Option<SeedFault>,
    },
    /// The question "Stop setting up your account?" is open over the gate.
    CancelAsked {
        /// The fault of the gate under the question.
        fault: Option<SeedFault>,
    },
}

impl SeedGate {
    /// The gate with no fault.
    pub(super) const fn idle() -> Self {
        Self::Idle { fault: None }
    }
}

/// What can happen on the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedGateEvent {
    /// "Show my seed".
    ShowPressed,
    /// The backend made a seed and the screen showed it, or it could not.
    Revealed(Result<GroupAsked, SeedFault>),
    /// "Cancel setup".
    CancelPressed,
    /// "Keep going", the close button or the backdrop of the question.
    KeepGoing,
    /// "Stop setup", in the question.
    StopSetup,
}

/// The seed on screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedShown {
    /// The seed is shown.
    Shown {
        /// The group that will be asked back.
        group: GroupAsked,
        /// An earlier seed of this flow was shown: the screen says that this
        /// one is new.
        new_seed: bool,
    },
    /// The question "Stop setting up your account?" covers the seed.
    CancelAsked {
        /// The group that will be asked back.
        group: GroupAsked,
        /// As in [`SeedShown::Shown`].
        new_seed: bool,
    },
}

/// What can happen while the seed is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedShownEvent {
    /// "Continue", with the state of the tick "I have written down all 16
    /// groups".
    ContinuePressed {
        /// The box was ticked.
        acknowledged: bool,
    },
    /// "Cancel setup".
    CancelPressed,
    /// "Keep going", the close button or the backdrop of the question.
    KeepGoing,
    /// "Stop setup", in the question.
    StopSetup,
}

/// The stop of the setup: back to the welcome, and the backend drops the
/// password and the seed. `seed_history` is what the next gate will say.
pub(super) fn stopped(session: &Session, seed_history: SeedHistory) -> Next {
    Next::to(Stage::Welcome(Welcome::Idle), session)
        .keeping(session.after_stop(seed_history))
        .then(Effect::CancelSetup)
}

/// The gate events, on the stage the flow is at.
pub(super) fn route_gate(stage: &Stage, session: &Session, event: SeedGateEvent) -> Step {
    match stage {
        Stage::SeedGate(gate) => on_gate(*gate, session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on_gate(state: SeedGate, session: &Session, event: SeedGateEvent) -> Step {
    match state {
        SeedGate::Idle { fault } => on_gate_idle(fault, session, event),
        SeedGate::CancelAsked { fault } => on_gate_asked(fault, session, event),
    }
}

fn on_gate_idle(fault: Option<SeedFault>, session: &Session, event: SeedGateEvent) -> Step {
    match event {
        SeedGateEvent::ShowPressed => {
            Ok(Next::to(Stage::SeedGate(SeedGate::Idle { fault }), session)
                .then(Effect::RevealSeed))
        }
        SeedGateEvent::Revealed(Ok(group)) => {
            let shown = SeedShown::Shown {
                group,
                new_seed: shown_before(session.seed_history()),
            };
            Ok(Next::to(Stage::SeedShown(shown), session))
        }
        SeedGateEvent::Revealed(Err(fault)) => Ok(Next::to(
            Stage::SeedGate(SeedGate::Idle { fault: Some(fault) }),
            session,
        )),
        SeedGateEvent::CancelPressed => Ok(Next::to(
            Stage::SeedGate(SeedGate::CancelAsked { fault }),
            session,
        )),
        SeedGateEvent::KeepGoing | SeedGateEvent::StopSetup => Err(Refusal::Unexpected),
    }
}

fn on_gate_asked(fault: Option<SeedFault>, session: &Session, event: SeedGateEvent) -> Step {
    match event {
        SeedGateEvent::KeepGoing => {
            Ok(Next::to(Stage::SeedGate(SeedGate::Idle { fault }), session))
        }
        SeedGateEvent::StopSetup => Ok(stopped(
            session,
            after_stop_at_the_gate(session.seed_history()),
        )),
        SeedGateEvent::ShowPressed | SeedGateEvent::CancelPressed | SeedGateEvent::Revealed(_) => {
            Err(Refusal::Unexpected)
        }
    }
}

/// What the next gate says after a stop at the gate. No seed is on screen at
/// the gate, so a flow that never showed one has no notes to throw away and
/// the next gate says nothing; after an earlier seed it says that the setup
/// was interrupted.
const fn after_stop_at_the_gate(history: SeedHistory) -> SeedHistory {
    match history {
        SeedHistory::First => SeedHistory::First,
        SeedHistory::Discarded | SeedHistory::Interrupted => SeedHistory::Interrupted,
        SeedHistory::LeftAtUnlock => SeedHistory::LeftAtUnlock,
    }
}

/// `true` when a seed of this flow was on screen before, so that its notes are
/// worthless. What an unlock found does not say that.
const fn shown_before(history: SeedHistory) -> bool {
    match history {
        SeedHistory::First | SeedHistory::LeftAtUnlock => false,
        SeedHistory::Discarded | SeedHistory::Interrupted => true,
    }
}

/// The events of the shown seed, on the stage the flow is at.
pub(super) fn route_shown(stage: &Stage, session: &Session, event: SeedShownEvent) -> Step {
    match stage {
        Stage::SeedShown(shown) => on_shown(*shown, session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on_shown(state: SeedShown, session: &Session, event: SeedShownEvent) -> Step {
    match (state, event) {
        (
            SeedShown::Shown { group, .. },
            SeedShownEvent::ContinuePressed { acknowledged: true },
        ) => Ok(Next::to(
            Stage::CheckNotes(CheckNotes::asking(group)),
            session,
        )),
        (
            SeedShown::Shown { .. },
            SeedShownEvent::ContinuePressed {
                acknowledged: false,
            },
        ) => Err(Refusal::NotAcknowledged),
        (SeedShown::Shown { group, new_seed }, SeedShownEvent::CancelPressed) => Ok(Next::to(
            Stage::SeedShown(SeedShown::CancelAsked { group, new_seed }),
            session,
        )),
        (SeedShown::CancelAsked { group, new_seed }, SeedShownEvent::KeepGoing) => Ok(Next::to(
            Stage::SeedShown(SeedShown::Shown { group, new_seed }),
            session,
        )),
        (SeedShown::CancelAsked { .. }, SeedShownEvent::StopSetup) => {
            Ok(stopped(session, SeedHistory::Interrupted))
        }
        (SeedShown::Shown { .. }, SeedShownEvent::KeepGoing | SeedShownEvent::StopSetup)
        | (
            SeedShown::CancelAsked { .. },
            SeedShownEvent::ContinuePressed { .. } | SeedShownEvent::CancelPressed,
        ) => Err(Refusal::Unexpected),
    }
}
