// SPDX-License-Identifier: AGPL-3.0-only
//! The welcome, and "I already have an account".

use super::{Effect, Next, NodeStep, Refusal, Session, Stage, Step, strings};
use crate::port::first_run::ProfileStart;

/// The welcome screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Welcome {
    /// Both buttons wait.
    Idle,
    /// The backend looks at the profile folder.
    Starting,
    /// The profile folder cannot take a new account.
    Refused(StartRefusal),
}

/// Why the profile folder cannot take a new account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartRefusal {
    /// This build makes no account on this operating system.
    TargetRefused,
    /// The folder holds an account already.
    ProfileExists,
    /// The folder is not there.
    FolderMissing,
    /// The folder cannot be used; the cause is not known.
    Unclassified,
}

/// What can happen on the welcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WelcomeEvent {
    /// "Create a new account".
    CreatePressed,
    /// "I already have an account".
    ExistingPressed,
    /// The backend said what the profile folder holds.
    StartChecked(ProfileStart),
}

/// What can happen on "I already have an account".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingEvent {
    /// "Back".
    BackPressed,
    /// "Link with another device".
    LinkPressed,
    /// "Restore with your recovery seed".
    RestorePressed,
}

/// The welcome events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: WelcomeEvent) -> Step {
    match stage {
        Stage::Welcome(welcome) => on(*welcome, session, event),
        Stage::ExistingAccount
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

fn on(state: Welcome, session: &Session, event: WelcomeEvent) -> Step {
    match (state, event) {
        (Welcome::Idle | Welcome::Refused(_), WelcomeEvent::CreatePressed) => {
            Ok(Next::to(Stage::Welcome(Welcome::Starting), session).then(Effect::CheckStart))
        }
        (Welcome::Idle | Welcome::Refused(_), WelcomeEvent::ExistingPressed) => {
            Ok(Next::to(Stage::ExistingAccount, session))
        }
        (Welcome::Starting, WelcomeEvent::CreatePressed | WelcomeEvent::ExistingPressed) => {
            Err(Refusal::Busy)
        }
        (Welcome::Starting, WelcomeEvent::StartChecked(start)) => {
            Ok(Next::to(after_start(start, session), session))
        }
        (Welcome::Idle | Welcome::Refused(_), WelcomeEvent::StartChecked(_)) => {
            Err(Refusal::Unexpected)
        }
    }
}

/// The stage after the backend looked at the profile folder.
fn after_start(start: ProfileStart, session: &Session) -> Stage {
    let refusal = match start {
        ProfileStart::Fresh => return Stage::Node(NodeStep::for_session(session)),
        ProfileStart::ProfileExists => StartRefusal::ProfileExists,
        ProfileStart::TargetRefused => StartRefusal::TargetRefused,
        ProfileStart::FolderMissing => StartRefusal::FolderMissing,
        ProfileStart::Unclassified => StartRefusal::Unclassified,
    };
    Stage::Welcome(Welcome::Refused(refusal))
}

/// The events of "I already have an account", on the stage the flow is at.
pub(super) fn route_existing(stage: &Stage, session: &Session, event: ExistingEvent) -> Step {
    match stage {
        Stage::ExistingAccount => on_existing(session, event),
        Stage::Welcome(_)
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

fn on_existing(session: &Session, event: ExistingEvent) -> Step {
    match event {
        ExistingEvent::BackPressed => Ok(Next::to(Stage::Welcome(Welcome::Idle), session)),
        // TODO(PS-053): link this device with another device of the account.
        ExistingEvent::LinkPressed => Err(Refusal::NotBuilt(strings::LINK_DEVICE.card)),
        // TODO(PS-1819): restore the account from its recovery seed.
        ExistingEvent::RestorePressed => Err(Refusal::NotBuilt(strings::RESTORE_FROM_SEED.card)),
    }
}
