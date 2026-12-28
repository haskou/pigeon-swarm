// SPDX-License-Identifier: AGPL-3.0-only
//! The welcome, and "I already have an account".
//!
//! At the launch the backend looks at the profile folder once, before either
//! button can be pressed: a folder that holds an account opens on its unlock
//! gate, one that takes a new account on the welcome, any other on a page of its
//! own ([`folder`]). "Create a new account" always looks again, with the same
//! answers.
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

pub mod folder;

use folder::{FolderEvent, FolderPage};

/// The welcome screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Welcome {
    /// Both buttons wait.
    Idle,
    /// The backend looks at the profile folder at the launch.
    Opening,
    /// The backend looks at the profile folder.
    Starting,
    /// This build makes no account on this operating system.
    TargetRefused,
    /// The account that was being opened or restored is not in the folder any
    /// more. The start of the app and "Create a new account" never lead here:
    /// they read the folder first.
    Interrupted,
    /// The folder holds no account to open and takes no new one.
    Folder(FolderPage),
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
    /// On the page of a folder that takes no new account.
    Folder(FolderEvent),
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
        (Welcome::Folder(page), WelcomeEvent::Folder(event)) => folder::on(page, session, event),
        (Welcome::Idle, WelcomeEvent::Launched) => Ok(looking(Welcome::Opening, session)),
        (
            Welcome::Opening,
            WelcomeEvent::Launched | WelcomeEvent::CreatePressed | WelcomeEvent::ExistingPressed,
        )
        | (Welcome::Starting, WelcomeEvent::CreatePressed | WelcomeEvent::ExistingPressed) => {
            Err(Refusal::Busy)
        }
        (
            Welcome::Idle | Welcome::TargetRefused | Welcome::Interrupted,
            WelcomeEvent::CreatePressed,
        ) => Ok(looking(Welcome::Starting, session)),
        (
            Welcome::Idle | Welcome::TargetRefused | Welcome::Interrupted,
            WelcomeEvent::ExistingPressed,
        ) => Ok(Next::to(
            Stage::ExistingAccount(Existing::Choosing),
            session,
        )),
        (Welcome::Opening, WelcomeEvent::StartChecked(start)) => Ok(after_launch(start, session)),
        (Welcome::Starting, WelcomeEvent::StartChecked(start)) => Ok(after_start(start, session)),
        (
            Welcome::Starting | Welcome::TargetRefused | Welcome::Interrupted | Welcome::Folder(_),
            WelcomeEvent::Launched,
        )
        | (
            Welcome::Idle | Welcome::TargetRefused | Welcome::Interrupted | Welcome::Folder(_),
            WelcomeEvent::StartChecked(_),
        )
        | (Welcome::Folder(_), WelcomeEvent::CreatePressed | WelcomeEvent::ExistingPressed)
        | (
            Welcome::Idle
            | Welcome::Opening
            | Welcome::Starting
            | Welcome::TargetRefused
            | Welcome::Interrupted,
            WelcomeEvent::Folder(_),
        ) => Err(Refusal::Unexpected),
    }
}

/// To `waiting`, while the backend looks at the profile folder.
fn looking(waiting: Welcome, session: &Session) -> Next {
    Next::to(Stage::Welcome(waiting), session).then(Effect::CheckStart)
}

/// The welcome after the account that was being opened or restored turned out to
/// be the leftover of an unfinished setup. A new account left it, and then the
/// notes of its seed open nothing; or a restore did, and then they open an
/// account that exists. The next gate says both.
pub(super) fn interrupted(session: &Session) -> Next {
    Next::to(
        Stage::Welcome(Welcome::Interrupted),
        &session
            .without_the_name()
            .with_seed_history(SeedHistory::LeftAtUnlock),
    )
}

/// The step after the backend looked at the profile folder for a new account: a
/// folder that takes one goes on to the node, any other says what the launch
/// says of it.
fn after_start(start: ProfileStart, session: &Session) -> Next {
    match start {
        ProfileStart::Fresh => Next::to(Stage::Node(NodeStep::for_session(session)), session),
        other @ (ProfileStart::ProfileExists { .. }
        | ProfileStart::KeyFileAlone
        | ProfileStart::UnusableKeyFile
        | ProfileStart::DatabaseAlone
        | ProfileStart::TargetRefused
        | ProfileStart::FolderMissing
        | ProfileStart::Unclassified) => after_launch(other, session),
    }
}

/// The step after the backend looked at the profile folder at the launch: a
/// folder that takes a new account stays on the welcome, one that holds an
/// account opens on its unlock gate, any other on the page that says what it
/// holds. Only the gate keeps the name of an account that was locked.
fn after_launch(start: ProfileStart, session: &Session) -> Next {
    let folder = |page| Stage::Welcome(Welcome::Folder(page));
    let stage = match start {
        ProfileStart::ProfileExists { tier } => {
            return Next::to(Stage::Unlock(Unlock::fresh(tier)), session);
        }
        ProfileStart::Fresh => Stage::Welcome(Welcome::Idle),
        ProfileStart::KeyFileAlone => folder(FolderPage::KeyFileAlone { waiting: true }),
        ProfileStart::UnusableKeyFile => folder(FolderPage::UnusableKeyFile),
        ProfileStart::DatabaseAlone => folder(FolderPage::DatabaseAlone),
        ProfileStart::Unclassified => folder(FolderPage::NotRead),
        ProfileStart::FolderMissing => folder(FolderPage::Missing),
        ProfileStart::TargetRefused => Stage::Welcome(Welcome::TargetRefused),
    };
    Next::to(stage, &session.without_the_name())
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

/// The step after the backend looked at the profile folder for a restore. A
/// folder that takes a new account takes a restore, also with the leftover of a
/// stopped creation in it. In any other the restore needs a folder of its own.
pub(super) fn after_look(start: ProfileStart, session: &Session) -> Next {
    match start {
        ProfileStart::Fresh => to_the_node(session),
        ProfileStart::ProfileExists { .. }
        | ProfileStart::KeyFileAlone
        | ProfileStart::UnusableKeyFile
        | ProfileStart::DatabaseAlone
        | ProfileStart::Unclassified => {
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
