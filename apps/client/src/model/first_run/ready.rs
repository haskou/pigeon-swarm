// SPDX-License-Identifier: AGPL-3.0-only
//! The account is ready: what the last screen shows, and the hand-over of the
//! open account to the app.

use super::{Effect, Next, Refusal, Session, Stage, Step};
use crate::port::first_run::{AccountNumber, NodeAddress, OpenAppFault, Tier};
use crate::port::username::OwnName;

/// The last screen of the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    /// The node the account, or this device, was published on.
    pub node: NodeAddress,
    /// How the key of this device is protected.
    pub tier: Tier,
    /// The account number, as the backend gave it.
    pub account_number: AccountNumber,
    /// The username the account holds: `None` where there is none, where it
    /// could not be read, and for a restored account, which was asked for none.
    pub username: Option<OwnName>,
    /// Which account it is: the words of the screen say so.
    pub account: ReadyFor,
    /// Where the hand-over to the app stands.
    pub phase: ReadyPhase,
}

/// The account the last screen is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyFor {
    /// The one the first run made.
    NewAccount,
    /// The one that was restored from its recovery seed.
    RestoredAccount,
    /// The one whose restore the person gave up, and the node took the last step
    /// after all: nothing was deleted.
    NotGivenUp,
}

/// Where the hand-over of the open account to the app stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyPhase {
    /// The screen as it first shows.
    Shown,
    /// "Open Pigeon Swarm" was pressed: the account goes over.
    Opening,
    /// The account did not go over.
    Failed(OpenAppFault),
    /// The app holds the account: the first run is finished.
    Opened,
}

/// What can happen on the last screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyEvent {
    /// "Open Pigeon Swarm".
    OpenPressed,
    /// The backend handed the account to the app, or could not.
    AppOpened(Result<(), OpenAppFault>),
}

/// The events of the last screen, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: ReadyEvent) -> Step {
    match stage {
        Stage::Ready(ready) => on(ready, session, event),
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
        | Stage::Restore(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on(ready: &Ready, session: &Session, event: ReadyEvent) -> Step {
    let at = |phase| {
        Next::to(
            Stage::Ready(Ready {
                phase,
                ..ready.clone()
            }),
            session,
        )
    };
    match (ready.phase, event) {
        (ReadyPhase::Shown | ReadyPhase::Failed(_), ReadyEvent::OpenPressed) => {
            Ok(at(ReadyPhase::Opening).then(Effect::OpenApp))
        }
        (ReadyPhase::Opening | ReadyPhase::Opened, ReadyEvent::OpenPressed) => Err(Refusal::Busy),
        (ReadyPhase::Opening, ReadyEvent::AppOpened(Ok(()))) => Ok(at(ReadyPhase::Opened)),
        (ReadyPhase::Opening, ReadyEvent::AppOpened(Err(fault))) => {
            Ok(at(ReadyPhase::Failed(fault)))
        }
        (
            ReadyPhase::Shown | ReadyPhase::Failed(_) | ReadyPhase::Opened,
            ReadyEvent::AppOpened(_),
        ) => Err(Refusal::Unexpected),
    }
}
