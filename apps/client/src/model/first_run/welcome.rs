// SPDX-License-Identifier: AGPL-3.0-only
//! The welcome, and "I already have an account".
//!
//! At the launch the backend looks at the profile folder once, before either
//! button can be pressed: a folder that holds an account opens on its unlock
//! gate, any other folder on the welcome. "Create a new account" looks again,
//! and a folder that holds an account leads to the same gate.
//!
//! "Restore with your recovery seed" looks at the folder too, before it asks for
//! a node or a seed. A folder with account data, damaged or not, takes no
//! restore: the screen says how to start the app with a new one
//! ([`super::restore::new_folder`]).

use super::{
    CameFrom, Effect, Next, NodeStep, Refusal, SeedHistory, Session, Setup, Stage, Step, Unlock,
    restore, strings,
};
use crate::port::first_run::ProfileStart;

/// The welcome screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Welcome {
    /// Both buttons wait.
    Idle,
    /// The backend looks at the profile folder at the launch.
    Opening,
    /// The backend looks at the profile folder.
    Starting,
    /// The profile folder cannot take a new account.
    Refused(StartRefusal),
    /// An earlier creation stopped half way: the folder holds no account.
    /// "Create a new account" goes on to the node without another look at the
    /// folder, which would read the leftover as an account.
    Interrupted,
}

/// Why the profile folder cannot take a new account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartRefusal {
    /// This build makes no account on this operating system.
    TargetRefused,
    /// The folder is not there.
    FolderMissing,
    /// The folder cannot be used; the cause is not known.
    Unclassified,
}

/// What can happen on the welcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WelcomeEvent {
    /// The window opened: the profile folder is looked at once.
    Launched,
    /// "Create a new account".
    CreatePressed,
    /// "I already have an account".
    ExistingPressed,
    /// The backend said what the profile folder holds.
    StartChecked(ProfileStart),
}

/// "I already have an account".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// The two ways wait.
    Choosing,
    /// The backend looks at the profile folder before a restore starts in it.
    Looking,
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
    /// The backend said what the profile folder holds.
    FolderChecked(ProfileStart),
}

/// The welcome events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: WelcomeEvent) -> Step {
    match stage {
        Stage::Welcome(welcome) => on(*welcome, session, event),
        Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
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

fn on(state: Welcome, session: &Session, event: WelcomeEvent) -> Step {
    match (state, event) {
        (Welcome::Idle, WelcomeEvent::Launched) => {
            Ok(Next::to(Stage::Welcome(Welcome::Opening), session).then(Effect::CheckStart))
        }
        (Welcome::Opening, WelcomeEvent::StartChecked(start)) => Ok(after_launch(start, session)),
        (
            Welcome::Opening,
            WelcomeEvent::Launched | WelcomeEvent::CreatePressed | WelcomeEvent::ExistingPressed,
        ) => Err(Refusal::Busy),
        (Welcome::Idle | Welcome::Refused(_), WelcomeEvent::CreatePressed) => {
            Ok(Next::to(Stage::Welcome(Welcome::Starting), session).then(Effect::CheckStart))
        }
        (Welcome::Interrupted, WelcomeEvent::CreatePressed) => Ok(Next::to(
            Stage::Node(NodeStep::for_session(session)),
            session,
        )),
        (
            Welcome::Idle | Welcome::Refused(_) | Welcome::Interrupted,
            WelcomeEvent::ExistingPressed,
        ) => Ok(Next::to(
            Stage::ExistingAccount(Existing::Choosing),
            session,
        )),
        (Welcome::Starting, WelcomeEvent::CreatePressed | WelcomeEvent::ExistingPressed) => {
            Err(Refusal::Busy)
        }
        (Welcome::Starting, WelcomeEvent::StartChecked(start)) => {
            Ok(Next::to(after_start(start, session), session))
        }
        (
            Welcome::Starting | Welcome::Refused(_) | Welcome::Interrupted,
            WelcomeEvent::Launched,
        )
        | (
            Welcome::Idle | Welcome::Refused(_) | Welcome::Interrupted,
            WelcomeEvent::StartChecked(_),
        ) => Err(Refusal::Unexpected),
    }
}

/// The welcome after an open found the leftover of an unfinished setup. A new
/// account left it, and then the notes of its seed open nothing; or a restore
/// did, and then they open an account that exists. The next gate says both.
pub(super) fn interrupted(session: &Session) -> Next {
    Next::to(
        Stage::Welcome(Welcome::Interrupted),
        &session
            .with_leftover(true)
            .with_seed_history(SeedHistory::LeftAtUnlock),
    )
}

/// The stage after the backend looked at the profile folder for a new
/// account: a fresh folder goes on to the node, a folder that holds an account
/// to its unlock gate.
fn after_start(start: ProfileStart, session: &Session) -> Stage {
    match start {
        ProfileStart::Fresh => Stage::Node(NodeStep::for_session(session)),
        other @ (ProfileStart::ProfileExists { .. }
        | ProfileStart::TargetRefused
        | ProfileStart::FolderMissing
        | ProfileStart::Unclassified) => after_launch(other, session).stage,
    }
}

/// The step after the backend looked at the profile folder at the launch: a
/// fresh folder stays on the welcome, a folder that holds an account opens on
/// its unlock gate, any other folder is a refusal on the welcome.
fn after_launch(start: ProfileStart, session: &Session) -> Next {
    let refusal = match start {
        ProfileStart::Fresh => return Next::to(Stage::Welcome(Welcome::Idle), session),
        ProfileStart::ProfileExists { tier } => {
            return Next::to(Stage::Unlock(Unlock::fresh(tier)), session);
        }
        ProfileStart::TargetRefused => StartRefusal::TargetRefused,
        ProfileStart::FolderMissing => StartRefusal::FolderMissing,
        ProfileStart::Unclassified => StartRefusal::Unclassified,
    };
    Next::to(Stage::Welcome(Welcome::Refused(refusal)), session)
}

/// The events of "I already have an account", on the stage the flow is at.
pub(super) fn route_existing(stage: &Stage, session: &Session, event: ExistingEvent) -> Step {
    match stage {
        Stage::ExistingAccount(existing) => on_existing(*existing, session, event),
        Stage::Welcome(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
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

fn on_existing(state: Existing, session: &Session, event: ExistingEvent) -> Step {
    match (state, event) {
        (Existing::Choosing, ExistingEvent::BackPressed) => {
            Ok(Next::to(Stage::Welcome(Welcome::Idle), session))
        }
        // Not built yet: link this device with another device of the account.
        (Existing::Choosing, ExistingEvent::LinkPressed) => {
            Err(Refusal::NotBuilt(strings::LINK_DEVICE))
        }
        (Existing::Choosing, ExistingEvent::RestorePressed) => {
            Ok(Next::to(Stage::ExistingAccount(Existing::Looking), session)
                .then(Effect::CheckFolder))
        }
        (Existing::Looking, ExistingEvent::FolderChecked(start)) => Ok(after_look(start, session)),
        (
            Existing::Looking,
            ExistingEvent::BackPressed | ExistingEvent::LinkPressed | ExistingEvent::RestorePressed,
        ) => Err(Refusal::Busy),
        (Existing::Choosing, ExistingEvent::FolderChecked(_)) => Err(Refusal::Unexpected),
    }
}

/// The step after the backend looked at the profile folder for a restore. What
/// an unfinished creation left reads as an account and is none: the restore
/// makes its profile there, as a new creation does.
fn after_look(start: ProfileStart, session: &Session) -> Next {
    match start {
        ProfileStart::ProfileExists { .. } if session.leftover() => to_the_node(session),
        ProfileStart::Fresh => to_the_node(session),
        ProfileStart::ProfileExists { .. } | ProfileStart::Unclassified => {
            restore::new_folder::shown(CameFrom::ExistingAccount, session)
        }
        // Another folder is no help here: the welcome says what is.
        other @ (ProfileStart::TargetRefused | ProfileStart::FolderMissing) => {
            after_launch(other, session)
        }
    }
}

/// To the first step of a restore in this folder: the node that has the account.
fn to_the_node(session: &Session) -> Next {
    let session = session.leading_to(Setup::Restore);
    Next::to(Stage::Node(NodeStep::for_session(&session)), &session)
}
